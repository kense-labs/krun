class Krun < Formula
  desc "Pure-K zero-HV sandbox, OCI container runtime, and Kubernetes CRI v1 / k3s gateway"
  homepage "https://github.com/kense-labs/krun"
  version "2.0.1"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/kense-labs/krun/releases/download/v#{version}/krun-v#{version}-darwin-arm64.tar.gz"
      sha256 "66d26f99bede22701c21d5d015e4f484d4e53a1c031be78875be85b7f85df7c8"
    end
  end

  on_linux do
    on_intel do
      url "https://github.com/kense-labs/krun/releases/download/v#{version}/krun-v#{version}-linux-x86_64.tar.gz"
      sha256 "9b8f664454fe8fad599422bd7582261474b9a1f0364c97e6573e12814b65415d"
    end
    on_arm do
      url "https://github.com/kense-labs/krun/releases/download/v#{version}/krun-v#{version}-linux-aarch64.tar.gz"
      sha256 "8f9f7af29a30e38e80196f93233214e45c83faef07beb3969f06547df8d0ec6b"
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
