class Krun < Formula
  desc "Cross-platform Linux microVM sandbox runtime on libkrun (WHP / HVF / KVM)"
  homepage "https://github.com/kense-labs/krun"
  version "1.3.0"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/kense-labs/krun/releases/download/v#{version}/krun-v#{version}-darwin-arm64.tar.gz"
      sha256 "6bad7ca288d6dcfeb8b1404edce3b17b1fd23195f12f7e5e578dd1d440e8606c"
    end
  end

  on_linux do
    on_intel do
      url "https://github.com/kense-labs/krun/releases/download/v#{version}/krun-v#{version}-linux-x86_64.tar.gz"
      sha256 "8872cbdfab2bd804d3c8add6b440445959b5f1b21b57f0b0d3ed6b484b6367c5"
    end
    on_arm do
      url "https://github.com/kense-labs/krun/releases/download/v#{version}/krun-v#{version}-linux-aarch64.tar.gz"
      sha256 "fc957da599b81c9b292434b47656e0297cdb80fad5821f222085b5176e7a3cb0"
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
