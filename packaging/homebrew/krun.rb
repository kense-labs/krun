class Krun < Formula
  desc "Cross-platform Linux microVM sandbox runtime on libkrun (WHP / HVF / KVM)"
  homepage "https://github.com/kense-labs/krun"
  version "1.4.0"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/kense-labs/krun/releases/download/v#{version}/krun-v#{version}-darwin-arm64.tar.gz"
      sha256 "c21d9dd63180ca0b54e735312e44978b1621a88938425907ce311231de3d1e35"
    end
  end

  on_linux do
    on_intel do
      url "https://github.com/kense-labs/krun/releases/download/v#{version}/krun-v#{version}-linux-x86_64.tar.gz"
      sha256 "d77e52316336c97f32985c68f57f0cc4d1f2b4b304a1787434bd60d5aa0d7171"
    end
    on_arm do
      url "https://github.com/kense-labs/krun/releases/download/v#{version}/krun-v#{version}-linux-aarch64.tar.gz"
      sha256 "9028094f71a2d2750d8c3bf3bbd9a323bf4267b4824723a9827f18ea10b37736"
    end
  end

  def install
    bin.install "bin/krun", "bin/krun-vm"
    (libexec/"bin").install "bin/krun-guest", "bin/krun-tools", "bin/krun-tools-probe"
    pkgshare.install "contracts"
  end

  test do
    assert_match "krun", shell_output("#{bin}/krun --help")
    assert_match "machine", shell_output("#{bin}/krun-vm --help")
  end
end
