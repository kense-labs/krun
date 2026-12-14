class Krun < Formula
  desc "Pure-K zero-HV sandbox, OCI container runtime, and Kubernetes CRI v1 / k3s gateway"
  homepage "https://github.com/kense-labs/krun"
  version "2.0.1"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/kense-labs/krun/releases/download/v#{version}/krun-v#{version}-darwin-arm64.tar.gz"
      sha256 "PENDING_V2_0_1_DARWIN_ARM64_SHA256"
    end
  end

  on_linux do
    on_intel do
      url "https://github.com/kense-labs/krun/releases/download/v#{version}/krun-v#{version}-linux-x86_64.tar.gz"
      sha256 "PENDING_V2_0_1_LINUX_X86_64_SHA256"
    end
    on_arm do
      url "https://github.com/kense-labs/krun/releases/download/v#{version}/krun-v#{version}-linux-aarch64.tar.gz"
      sha256 "PENDING_V2_0_1_LINUX_AARCH64_SHA256"
    end
  end

  def install
    bin.install "bin/krun", "bin/krun-vm", "bin/knix"
    bin.install "bin/knix-bootstrap" if File.exist?("bin/knix-bootstrap")
    pkgshare.install "contracts"
  end

  test do
    assert_match "2.0.1-k", shell_output("#{bin}/krun version")
    assert_match(/"ready":\s*true/, shell_output("#{bin}/krun doctor"))
  end
end
