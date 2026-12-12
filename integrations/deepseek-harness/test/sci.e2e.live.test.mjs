import test from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { performance } from "node:perf_hooks";

import { apply, createKrunPythonWorker, createKrunShellExecutor } from "../src/index.mjs";

const LIVE = process.env.KRUN_DSH_SCI_E2E === "1" || process.env.KRUN_LIVE_E2E === "1";
const SCI_PACK = process.env.KRUN_SCI_PACK || undefined;

test(
  "Live krun microVM Scientific Computing E2E (NumPy/OpenBLAS, SciPy, Pandas, Matplotlib, sklearn, SymPy, h5py, multiprocessing/shm, RO sci-pack & isolation)",
  { skip: !LIVE, timeout: 180_000 },
  async () => {
    const workspace = mkdtempSync(join(tmpdir(), "dsh-krun-sci-ws-"));
    writeFileSync(
      join(workspace, "input.csv"),
      "x,y\n1,2.1\n2,3.9\n3,6.2\n4,8.0\n5,10.1\n6,11.8\n",
      "utf8",
    );

    const prompts = [];
    const ctx = {
      sandboxPolicy: {
        defaultMode: "workspace-write",
        resolve: () => ({ mode: "workspace-write", workspaceRoot: workspace }),
      },
      inject(deps, cb) {
        if (deps.includes("systemPrompt")) {
          cb({
            systemPrompt: {
              getContextOrder: () => 110,
              context(entry) {
                prompts.push(entry);
              },
            },
          });
        }
      },
      effect() {},
    };

    const executor = apply(ctx, {
      networkMode: "offline",
      defaultSandboxMode: "workspace-write",
      ...(SCI_PACK ? { sciPack: SCI_PACK } : { vcpus: 4, vmMemoryMiB: 2048 }),
    });

    const rwPolicy = { mode: "workspace-write", workspaceRoot: workspace };
    const roPolicy = { mode: "read-only", workspaceRoot: workspace };

    try {
      // ── 1. Boot VM, verify exported PATH, sys.executable, /dev/shm & scientific probe ──
      const tBoot0 = performance.now();
      const rBoot = await (
        await executor.execute(
          executor.resolve({
            command: [
              "python3 -c 'import os, sys, json; print(json.dumps({",
              '  "path": os.environ.get("PATH"),',
              '  "pypath": os.environ.get("PYTHONPATH"),',
              '  "ldpath": os.environ.get("LD_LIBRARY_PATH"),',
              '  "mpl": os.environ.get("MPLBACKEND"),',
              '  "omp": os.environ.get("OMP_NUM_THREADS"),',
              '  "exe": sys.executable,',
              '  "shm_w": os.access("/dev/shm", os.W_OK),',
              '  "uid": os.getuid()',
              "}))'",
            ].join("\n"),
            workdir: workspace,
            sandboxPolicy: rwPolicy,
          }),
        )
      ).result();
      const bootMs = performance.now() - tBoot0;
      assert.equal(rBoot.exitCode, 0, `boot stderr=${rBoot.stderr.text}`);
      const envInfo = JSON.parse(rBoot.stdout.text.trim());
      assert.ok(envInfo.path && envInfo.path.length > 0, "PATH must be exported to child processes");
      assert.ok(envInfo.exe && envInfo.exe.includes("python"), `sys.executable must resolve, got ${envInfo.exe}`);
      assert.equal(envInfo.mpl, "Agg");
      assert.equal(envInfo.shm_w, true, "/dev/shm must be writable by uid=2000");
      assert.equal(envInfo.uid, 2000);
      if (SCI_PACK) {
        assert.match(envInfo.path, /\/opt\/krun\/sci\/bin/);
        assert.match(envInfo.pypath ?? "", /\/opt\/krun\/sci\/site-packages/);
        assert.match(envInfo.ldpath ?? "", /\/opt\/krun\/sci\/lib/);
      }

      const tools = executor.runtime.guestTools;
      console.log(`krun-sci boot=${bootMs.toFixed(0)}ms tools=${JSON.stringify(tools)}`);
      for (const reqPkg of ["numpy", "scipy", "pandas", "matplotlib", "sklearn", "sympy", "statsmodels", "h5py"]) {
        assert.ok(tools.sci.includes(reqPkg), `expected scientific package ${reqPkg} in guestTools.sci=${JSON.stringify(tools.sci)}`);
      }
      assert.equal(prompts.length, 1);
      const sysPromptText = prompts[0].text();
      assert.match(sysPromptText, /Preinstalled scientific Python libraries:.*numpy.*scipy.*pandas/);

      // ── 2. Numerical Linear Algebra & BLAS GFLOPS + SciPy (linalg, sparse, optimize, ODE) ──
      const rNum = await (
        await executor.execute(
          executor.resolve({
            command: `python3 - <<'PY'
import json, time
import numpy as np
from scipy import linalg, sparse, optimize, integrate
from scipy.sparse.linalg import spsolve

rng = np.random.default_rng(2026)
n = 1024
A = rng.standard_normal((n, n))
B = rng.standard_normal((n, n))
# Warm up OpenBLAS kernels
_ = A[:64, :64] @ B[:64, :64]
t0 = time.perf_counter()
C = A @ B
dt = time.perf_counter() - t0
gflops = (2.0 * (n ** 3)) / dt / 1e9

# Linear system accuracy
M = rng.standard_normal((128, 128)) + 5.0 * np.eye(128)
rhs = rng.standard_normal(128)
x = linalg.solve(M, rhs)
lin_err = float(np.linalg.norm(M @ x - rhs))

# FFT roundtrip
sig = np.sin(np.linspace(0, 8 * np.pi, 4096))
fft_err = float(np.max(np.abs(np.fft.ifft(np.fft.fft(sig)).real - sig)))

# Sparse solve
S = sparse.diags([-1, 4, -1], [-1, 0, 1], shape=(500, 500), format="csc")
sx = spsolve(S, np.ones(500))
sparse_err = float(np.linalg.norm(S @ sx - np.ones(500)))

# Rosenbrock optimization
opt = optimize.minimize(lambda v: (1 - v[0])**2 + 100*(v[1] - v[0]**2)**2, [0.0, 0.0], method="BFGS")

# Harmonic oscillator ODE y'' = -y, y(0)=1, y'(0)=0 => y(pi) = -1
sol = integrate.solve_ivp(lambda t, y: [y[1], -y[0]], [0, np.pi], [1.0, 0.0], rtol=1e-8, atol=1e-10)
ode_err = float(abs(sol.y[0, -1] - (-1.0)))

print(json.dumps({
    "gflops": round(gflops, 2),
    "dgemm_ms": round(dt * 1000, 1),
    "lin_err": lin_err,
    "fft_err": fft_err,
    "sparse_err": sparse_err,
    "opt_ok": bool(opt.success and np.allclose(opt.x, [1.0, 1.0], atol=1e-4)),
    "ode_err": ode_err,
}))
PY`,
            workdir: workspace,
            sandboxPolicy: rwPolicy,
          }),
        )
      ).result();
      assert.equal(rNum.exitCode, 0, `numpy/scipy stderr=${rNum.stderr.text}`);
      const numStats = JSON.parse(rNum.stdout.text.trim());
      console.log(`krun-sci DGEMM(1024)=${numStats.gflops} GFLOPS (${numStats.dgemm_ms}ms)`);
      assert.ok(numStats.gflops > 0.5, `unexpectedly low BLAS throughput: ${numStats.gflops} GFLOPS`);
      assert.ok(numStats.lin_err < 1e-10);
      assert.ok(numStats.fft_err < 1e-12);
      assert.ok(numStats.sparse_err < 1e-10);
      assert.equal(numStats.opt_ok, true);
      assert.ok(numStats.ode_err < 1e-6);

      // ── 3. Pandas + openpyxl + h5py + Matplotlib (Agg) + Pillow over live FUSE ──
      const rDataPlot = await (
        await executor.execute(
          executor.resolve({
            command: `python3 - <<'PY'
import json
import numpy as np
import pandas as pd
import h5py
import matplotlib.pyplot as plt
from PIL import Image

df = pd.read_csv("/mnt/workspace/input.csv")
df["y_hat"] = 2.0 * df["x"]
df["resid"] = df["y"] - df["y_hat"]
df.to_csv("/mnt/workspace/results.csv", index=False)
df.to_excel("/mnt/workspace/results.xlsx", index=False)

with h5py.File("/mnt/workspace/matrix.h5", "w") as hf:
    hf.create_dataset("data", data=np.arange(100, dtype=np.float64).reshape(10, 10), compression="gzip")

fig, ax = plt.subplots(figsize=(5, 3), dpi=150)
ax.plot(df["x"], df["y"], "o-", label="observed")
ax.plot(df["x"], df["y_hat"], "--", label="model")
ax.set_title("krun Scientific Plot")
ax.legend()
fig.savefig("/mnt/workspace/figure.png", bbox_inches="tight")
fig.savefig("/mnt/workspace/figure.svg", bbox_inches="tight")
plt.close(fig)

img = np.asarray(Image.open("/mnt/workspace/figure.png").convert("RGB"))
print(json.dumps({
    "rows": len(df),
    "mean_abs_resid": round(float(df["resid"].abs().mean()), 4),
    "img_shape": list(img.shape),
    "img_std": round(float(img.std()), 2),
}))
PY`,
            workdir: workspace,
            sandboxPolicy: rwPolicy,
          }),
        )
      ).result();
      assert.equal(rDataPlot.exitCode, 0, `data/plot stderr=${rDataPlot.stderr.text}`);
      assert.equal(rDataPlot.stderr.text.trim(), "", `expected clean stderr (no HDF5 warning), got: ${rDataPlot.stderr.text}`);
      const dp = JSON.parse(rDataPlot.stdout.text.trim());
      assert.equal(dp.rows, 6);
      assert.ok(dp.img_std > 10, `plot image appears blank (std=${dp.img_std})`);
      // Verify host sees valid PNG, SVG, XLSX (ZIP magic), and HDF5 magic bytes over FUSE!
      const pngBytes = readFileSync(join(workspace, "figure.png"));
      assert.deepEqual([...pngBytes.subarray(0, 8)], [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
      const xlsxBytes = readFileSync(join(workspace, "results.xlsx"));
      assert.deepEqual([...xlsxBytes.subarray(0, 4)], [0x50, 0x4b, 0x03, 0x04]);
      const h5Bytes = readFileSync(join(workspace, "matrix.h5"));
      assert.deepEqual([...h5Bytes.subarray(0, 8)], [0x89, 0x48, 0x44, 0x46, 0x0d, 0x0a, 0x1a, 0x0a]);
      assert.match(readFileSync(join(workspace, "figure.svg"), "utf8"), /<svg/);

      // ── 4. scikit-learn + statsmodels + SymPy + NetworkX ──
      const rMlSym = await (
        await executor.execute(
          executor.resolve({
            command: `python3 - <<'PY'
import json
import numpy as np
from sklearn.linear_model import Ridge
from sklearn.decomposition import PCA
from sklearn.model_selection import cross_val_score
import statsmodels.api as sm
import sympy as sp
import networkx as nx

rng = np.random.default_rng(7)
X = rng.standard_normal((120, 4))
y = 3.0 * X[:, 0] - 2.0 * X[:, 1] + 0.1 * rng.standard_normal(120)
r2_cv = float(cross_val_score(Ridge(alpha=0.1), X, y, cv=5).mean())
pca_var = float(PCA(n_components=2).fit(X).explained_variance_ratio_.sum())
ols = sm.OLS(y, sm.add_constant(X)).fit()

t = sp.Symbol("t")
integral = int(sp.integrate(sp.sin(t), (t, 0, sp.pi)))
roots = [int(r) for r in sp.solve(t**2 - 5*t + 6, t)]

G = nx.DiGraph([(0, 1), (1, 2), (2, 0), (2, 3), (3, 0)])
pr = nx.pagerank(G)
sp_len = nx.shortest_path_length(G, 0, 3)

print(json.dumps({
    "r2_cv": round(r2_cv, 4),
    "pca_var": round(pca_var, 4),
    "ols_r2": round(float(ols.rsquared), 4),
    "integral": integral,
    "roots": sorted(roots),
    "sp_len": sp_len,
    "pr_sum": round(sum(pr.values()), 6),
}))
PY`,
            workdir: workspace,
            sandboxPolicy: rwPolicy,
          }),
        )
      ).result();
      assert.equal(rMlSym.exitCode, 0, `ml/sympy stderr=${rMlSym.stderr.text}`);
      const ml = JSON.parse(rMlSym.stdout.text.trim());
      assert.ok(ml.r2_cv > 0.98, `expected R2 > 0.98, got ${ml.r2_cv}`);
      assert.ok(ml.ols_r2 > 0.99);
      assert.equal(ml.integral, 2);
      assert.deepEqual(ml.roots, [2, 3]);
      assert.equal(ml.sp_len, 3);
      assert.ok(Math.abs(ml.pr_sum - 1.0) < 1e-5);

      // ── 5. Python multiprocessing.Queue + Pool (forkserver) + POSIX SharedMemory (verifies PATH + /dev/shm fix!) ──
      const rMp = await (
        await executor.execute(
          executor.resolve({
            command: `cat <<'PY' > /tmp/mp_test.py
import multiprocessing as mp
from multiprocessing import shared_memory
import numpy as np

def sq(x):
    return x * x

if __name__ == "__main__":
    q = mp.Queue()
    q.put("QUEUE_OK")
    assert q.get(timeout=5) == "QUEUE_OK"

    with mp.Pool(processes=2) as pool:
        out = pool.map(sq, [1, 2, 3, 4, 5])
    assert out == [1, 4, 9, 16, 25], out

    shm = shared_memory.SharedMemory(create=True, size=64)
    try:
        arr = np.ndarray((8,), dtype=np.int64, buffer=shm.buf)
        arr[:] = np.arange(8, dtype=np.int64) * 10
        shm2 = shared_memory.SharedMemory(name=shm.name)
        try:
            arr2 = np.ndarray((8,), dtype=np.int64, buffer=shm2.buf)
            assert list(arr2) == [0, 10, 20, 30, 40, 50, 60, 70]
        finally:
            shm2.close()
    finally:
        shm.close()
        shm.unlink()
    print("MP_SHM_POOL_ALL_OK")
PY
python3 /tmp/mp_test.py`,
            workdir: workspace,
            sandboxPolicy: rwPolicy,
          }),
        )
      ).result();
      assert.equal(rMp.exitCode, 0, `multiprocessing stderr=${rMp.stderr.text}`);
      assert.match(rMp.stdout.text, /MP_SHM_POOL_ALL_OK/);

      // ── 6. Cross-job private /dev/shm isolation (concurrent jobs cannot see each other's POSIX shm) ──
      const hA = await executor.execute(
        executor.resolve({
          command: `python3 -c '
import time
with open("/dev/shm/krun_job_a_secret", "w") as f:
    f.write("TOP_SECRET_A")
print("SHM_A_READY", flush=True)
time.sleep(1.0)
'`,
          workdir: workspace,
          sandboxPolicy: rwPolicy,
        }),
      );
      const waitReady = Date.now() + 5_000;
      let aOut = "";
      while (Date.now() < waitReady && !aOut.includes("SHM_A_READY")) {
        aOut += hA.readOutput().delta;
        if (!aOut.includes("SHM_A_READY")) await new Promise((r) => setTimeout(r, 20));
      }
      assert.match(aOut, /SHM_A_READY/);
      const rB = await (
        await executor.execute(
          executor.resolve({
            command: `python3 -c 'import os; print("VISIBLE=" + str(os.path.exists("/dev/shm/krun_job_a_secret")))'`,
            workdir: workspace,
            sandboxPolicy: rwPolicy,
          }),
        )
      ).result();
      await hA.result();
      assert.equal(rB.exitCode, 0);
      assert.equal(rB.stdout.text.trim(), "VISIBLE=False", "concurrent jobs must have isolated /dev/shm");

      // ── 7. Immutable /opt/krun/sci tamper protection (kernel MS_RDONLY) ──
      if (SCI_PACK) {
        const rTamper = await (
          await executor.execute(
            executor.resolve({
              command: "echo pwn > /opt/krun/sci/tamper.txt",
              workdir: workspace,
              sandboxPolicy: rwPolicy,
            }),
          )
        ).result();
        assert.notEqual(rTamper.exitCode, 0);
        assert.equal(rTamper.sandbox.denied, true, "writes to /opt/krun/sci must be denied with EROFS");
      }

      // ── 8. Read-only scientific analysis mode (reads host CSV, plots to /tmp, refuses workspace write) ──
      const rRoSci = await (
        await executor.execute(
          executor.resolve({
            command: `python3 - <<'PY'
import os
import pandas as pd
import matplotlib.pyplot as plt
df = pd.read_csv("/mnt/workspace/input.csv")
fig, ax = plt.subplots()
ax.scatter(df["x"], df["y"])
fig.savefig("/tmp/ro_analysis.png")
plt.close(fig)
assert os.path.getsize("/tmp/ro_analysis.png") > 1000
print("RO_ANALYSIS_OK", round(float(df["y"].mean()), 3))
PY
echo blocked > /mnt/workspace/input.csv`,
            workdir: workspace,
            sandboxPolicy: roPolicy,
          }),
        )
      ).result();
      assert.notEqual(rRoSci.exitCode, 0);
      assert.match(rRoSci.stdout.text, /RO_ANALYSIS_OK 7\.017/);
      assert.equal(rRoSci.sandbox.denied, true);
      assert.equal(existsSync(join(workspace, "__pycache__")), false);

      // ── 9. Warm NumPy execution latency ──
      const tWarm0 = performance.now();
      const rWarm = await (
        await executor.execute(
          executor.resolve({
            command: 'python3 -c "import numpy as np; print(float(np.linalg.norm([3.0, 4.0])))"',
            workdir: workspace,
            sandboxPolicy: rwPolicy,
          }),
        )
      ).result();
      const warmNumpyMs = performance.now() - tWarm0;
      assert.equal(rWarm.exitCode, 0);
      assert.equal(rWarm.stdout.text.trim(), "5.0");
      console.log(`krun-sci warm numpy exec=${warmNumpyMs.toFixed(1)}ms`);

      // ── 10. Persistent KrunPythonWorker multi-step NumPy/SciPy execution ──
      const pyWorker = createKrunPythonWorker(executor, {
        workdir: workspace,
        workspaceRoot: workspace,
        preload: ["numpy", "scipy.linalg"],
      });
      try {
        await pyWorker.start();
        const s1 = await pyWorker.eval("import numpy as np\na = np.arange(1, 5, dtype=np.float64)\nprint(float(a.sum()))");
        assert.equal(s1.ok, true, s1.error ?? "");
        assert.equal(s1.stdout.trim(), "10.0");
        const s2 = await pyWorker.eval("print(float(np.linalg.norm(a)))");
        assert.equal(s2.ok, true, s2.error ?? "");
        assert.ok(Math.abs(Number(s2.stdout.trim()) - Math.sqrt(30)) < 1e-6);
        const s3 = await pyWorker.reset();
        assert.equal(s3.ok, true);
        const s4 = await pyWorker.eval("import numpy as np\nprint('a' in globals(), int(np.eye(3).trace()))");
        assert.equal(s4.ok, true, s4.error ?? "");
        assert.equal(s4.stdout.trim(), "False 3");
        console.log(`krun-sci KrunPythonWorker step2=${s2.durationMs.toFixed(2)}ms step4=${s4.durationMs.toFixed(2)}ms`);
      } finally {
        await pyWorker.close();
      }
    } finally {
      await executor.dispose();
      rmSync(workspace, { recursive: true, force: true });
    }
  },
);
