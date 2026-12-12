class Krun < Formula
  desc "Cross-platform Linux microVM sandbox runtime on libkrun (WHP / HVF / KVM)"
  homepage "https://github.com/kense-labs/krun"
  version "1.0.0"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/kense-labs/krun/releases/download/v#{version}/krun-v#{version}-darwin-arm64.tar.gz"
      sha256 "REPLACE_WITH_RELEASE_SHA256_DARWIN_ARM64"
    end
  end

  on_linux do
    on_intel do
      url "https://github.com/kense-labs/krun/releases/download/v#{version}/krun-v#{version}-linux-x86_64.tar.gz"
      sha256 "REPLACE_WITH_RELEASE_SHA256_LINUX_X86_64"
    end
    on_arm do
      url "https://github.com/kense-labs/krun/releases/download/v#{version}/krun-v#{version}-linux-aarch64.tar.gz"
      sha256 "REPLACE_WITH_RELEASE_SHA256_LINUX_AARCH64"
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
