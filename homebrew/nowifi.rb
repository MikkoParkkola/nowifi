# typed: strict
# frozen_string_literal: true

# Formula for the nowifi CLI binary releases.
class Nowifi < Formula
  desc "Captive portal bypass and Wi-Fi password recovery for macOS and Linux"
  homepage "https://github.com/MikkoParkkola/nowifi"
  version "0.17.0"
  license "AGPL-3.0-or-later"

  on_macos do
    on_arm do
      url "https://github.com/MikkoParkkola/nowifi/releases/download/v0.17.0/nowifi-darwin-arm64.tar.gz"
      sha256 "8460790e7ca28d1859d34c45845c0d448688048c7924186c6cd5ed3a5da84234"
    end
    on_intel do
      url "https://github.com/MikkoParkkola/nowifi/releases/download/v0.17.0/nowifi-darwin-amd64.tar.gz"
      sha256 "4a13a895317b9b33b2088917fd76ee4daa806ed50689fdfd13b6ef9cf76e8ea5"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/MikkoParkkola/nowifi/releases/download/v0.17.0/nowifi-linux-arm64.tar.gz"
      sha256 "6a3b806dd2d088bc3ddd7317c2b191020c88d13e7e1597a438edc6f1fabc670c"
    end
    on_intel do
      url "https://github.com/MikkoParkkola/nowifi/releases/download/v0.17.0/nowifi-linux-amd64.tar.gz"
      sha256 "5ef4897946e974270e890a581f0c858daadef766c0ac521011f3a71ef8afd551"
    end
  end

  depends_on "aircrack-ng"
  depends_on "hashcat"
  depends_on "hcxtools"
  depends_on "hcxdumptool"
  depends_on "reaver"
  depends_on "iodine"
  depends_on "hans"
  depends_on "dnscrypt-proxy"

  def install
    pattern = OS.mac? ? "nowifi-darwin-*" : "nowifi-linux-*"
    binary = Dir[pattern].first
    odie "no nowifi binary in tarball" unless binary
    bin.install binary => "nowifi"
    return unless OS.mac?

    helper = Dir["nowifi-helper-darwin-*"].first
    odie "no nowifi privileged helper in macOS tarball" unless helper
    bin.install helper => "nowifi-helper"
  end

  def post_install
    # Complete supported offline preparation while the machine is online.
    system bin/"nowifi", "tools", "install", "--all", "--yes"
  end

  def caveats
    <<~EOS
      Bully is not available as a supported Homebrew package, and ntpescape has
      no verified package source. Install local builds if needed, then run
      `nowifi tools check --json` for an exact report.
      Password attacks use built-in candidates or a user-supplied local file;
      nowifi does not download a password corpus implicitly.
      Wireless adapter drivers and monitor-mode/injection support are hardware-
      and OS-specific; this formula does not install universal adapter drivers.
      On macOS, approve the fixed network helper from the GUI or run
      `sudo nowifi privilege install`. Check readiness with `nowifi preflight`.
    EOS
  end

  test do
    assert_match "nowifi", shell_output("#{bin}/nowifi --version")
  end
end
