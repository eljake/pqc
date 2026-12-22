#!/bin/sh
# Write the Homebrew formula for a release into a checkout of the tap
# (eljake/homebrew-tap), using the checksums in the release's SHA256SUMS.txt.
#   update-tap.sh <dist dir> <tap checkout> <version, without the v>
set -eu
dist=$1 tap=$2 version=$3

sum() {
  s=$(awk -v f="pqc-v$version-$1.tar.gz" '$2 == f { print $1 }' "$dist/SHA256SUMS.txt")
  [ -n "$s" ] || { echo "no checksum for pqc-v$version-$1.tar.gz" >&2; exit 1; }
  printf '%s' "$s"
}
arm_mac=$(sum aarch64-macos)
intel_mac=$(sum x86_64-macos)
intel_linux=$(sum x86_64-linux)
base="https://github.com/eljake/pqc/releases/download/v$version"

mkdir -p "$tap/Formula"
cat > "$tap/Formula/pqc.rb" <<RUBY
class Pqc < Formula
  desc "Post-quantum (ML-KEM-768 + X25519) file and text encryption"
  homepage "https://github.com/eljake/pqc"
  version "$version"
  license "GPL-3.0-only"

  on_macos do
    on_arm do
      url "$base/pqc-v$version-aarch64-macos.tar.gz"
      sha256 "$arm_mac"
    end
    on_intel do
      url "$base/pqc-v$version-x86_64-macos.tar.gz"
      sha256 "$intel_mac"
    end
  end

  on_linux do
    on_intel do
      url "$base/pqc-v$version-x86_64-linux.tar.gz"
      sha256 "$intel_linux"
    end
  end

  def install
    bin.install "pqc"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/pqc --version")

    system bin/"pqc", "keygen", "alice", "--no-passphrase"
    (testpath/"hello.txt").write "hello from the test"
    system bin/"pqc", "encrypt", "-k", "alice.pub", "-o", "hello.enc", "hello.txt"
    system bin/"pqc", "decrypt", "-k", "alice.sec", "-o", "hello.out", "hello.enc"
    assert_equal "hello from the test", (testpath/"hello.out").read
  end
end
RUBY
