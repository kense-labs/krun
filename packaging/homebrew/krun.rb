class Krun < Formula
  desc "Pure-K zero-HV sandbox, OCI container runtime, and Kubernetes CRI v1 / k3s gateway"
  homepage "https://github.com/kense-labs/krun"
  version "2.2.0"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/kense-labs/krun/releases/download/v#{version}/krun-v#{version}-darwin-arm64.tar.gz"
      sha256 "2206ea58cbdac04b4b5b707a6631f036fa79b03a183507205609e43158a109bc"
    end
  end

  on_linux do
    on_intel do
      url "https://github.com/kense-labs/krun/releases/download/v#{version}/krun-v#{version}-linux-x86_64.tar.gz"
      sha256 "2ad59f980ed97cb892002b158ac0e918f6fdbfc6f24d8ef7efc271630cc35151"
    end
    on_arm do
      url "https://github.com/kense-labs/krun/releases/download/v#{version}/krun-v#{version}-linux-aarch64.tar.gz"
      sha256 "816f68c0c4f02fcb342493c73f3fa86764d6f7f416c453b28b2e2966d42bd7a3"
    end
  end

  def install
    bin.install "bin/krun", "bin/krun-vm", "bin/knix"
    bin.install "bin/knix-bootstrap" if File.exist?("bin/knix-bootstrap")
    pkgshare.install "contracts"
  end

  test do
    assert_match "2.2.0-k", shell_output("#{bin}/krun version")
    assert_match(/"ready":\s*true/, shell_output("#{bin}/krun doctor"))
  end
end
