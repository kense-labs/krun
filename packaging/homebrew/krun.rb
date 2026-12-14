class Krun < Formula
  desc "Pure-K zero-HV sandbox, OCI container runtime, and Kubernetes CRI v1 / k3s gateway"
  homepage "https://github.com/kense-labs/krun"
  version "2.1.0"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/kense-labs/krun/releases/download/v#{version}/krun-v#{version}-darwin-arm64.tar.gz"
      sha256 "8e0e6ab376bbeea8240b7693cadc218fa6fc8ef0b42bf63dae4220320bcb014b"
    end
  end

  on_linux do
    on_intel do
      url "https://github.com/kense-labs/krun/releases/download/v#{version}/krun-v#{version}-linux-x86_64.tar.gz"
      sha256 "fcf4f01920cb3e68e387b1c735461bd77169e7f9da6066d8306b8fbb97df431e"
    end
    on_arm do
      url "https://github.com/kense-labs/krun/releases/download/v#{version}/krun-v#{version}-linux-aarch64.tar.gz"
      sha256 "f92c0202b11f5c439ced21545672b95a138a55d9068275b53c87f9e486aa96bc"
    end
  end

  def install
    bin.install "bin/krun", "bin/krun-vm", "bin/knix"
    bin.install "bin/knix-bootstrap" if File.exist?("bin/knix-bootstrap")
    pkgshare.install "contracts"
  end

  test do
    assert_match "2.1.0-k", shell_output("#{bin}/krun version")
    assert_match(/"ready":\s*true/, shell_output("#{bin}/krun doctor"))
  end
end
