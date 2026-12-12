class Krun < Formula
  desc "Cross-platform Linux microVM sandbox runtime on libkrun (WHP / HVF / KVM)"
  homepage "https://github.com/kense-labs/krun"
  version "1.2.0"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/kense-labs/krun/releases/download/v#{version}/krun-v#{version}-darwin-arm64.tar.gz"
      sha256 "c519f12e9a98546f2645a7efadc196cfeeece0520cd6f9ff7de6313772e16563"
    end
  end

  on_linux do
    on_intel do
      url "https://github.com/kense-labs/krun/releases/download/v#{version}/krun-v#{version}-linux-x86_64.tar.gz"
      sha256 "6f1771bd7df992da88f9ff13c7d71c47a4174a41980cf2e9f3198d140866e85c"
    end
    on_arm do
      url "https://github.com/kense-labs/krun/releases/download/v#{version}/krun-v#{version}-linux-aarch64.tar.gz"
      sha256 "84882f0e73f31a544558ce62036ffa9bb5020a7844271971ddecefadd9f2c8dc"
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
