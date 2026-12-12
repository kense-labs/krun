class Krun < Formula
  desc "Cross-platform Linux microVM sandbox runtime on libkrun (WHP / HVF / KVM)"
  homepage "https://github.com/kense-labs/krun"
  version "1.0.0"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/kense-labs/krun/releases/download/v#{version}/krun-v#{version}-darwin-arm64.tar.gz"
      sha256 "c4eb2ba14e46412fc68a4812663bc8e44794549ffd223c721cc6aff9e86e26bc"
    end
  end

  on_linux do
    on_intel do
      url "https://github.com/kense-labs/krun/releases/download/v#{version}/krun-v#{version}-linux-x86_64.tar.gz"
      sha256 "bca0b239b8054555e5cf8b9effcb2d58194cd7b6d35850a0138309b90614017b"
    end
    on_arm do
      url "https://github.com/kense-labs/krun/releases/download/v#{version}/krun-v#{version}-linux-aarch64.tar.gz"
      sha256 "0d40b8ded492c237b9fe9f11ff7ac685a64f17744b1a79fd084298cdcf89fcc7"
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
