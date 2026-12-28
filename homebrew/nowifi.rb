# typed: strict
# frozen_string_literal: true

# Formula for the nowifi CLI binary releases.
class Nowifi < Formula
  desc "Captive portal bypass and Wi-Fi password recovery for macOS and Linux"
  homepage "https://github.com/MikkoParkkola/nowifi"
  version "0.16.4"
  license "AGPL-3.0-or-later"

  on_macos do
    on_arm do
      url "https://github.com/MikkoParkkola/nowifi/releases/download/v0.16.4/nowifi-darwin-arm64.tar.gz"
      sha256 "1cafe94a3ce04a1b47de5ee38afb43052aad201e7b0b5d6f3beabb08d2cbc474"
    end
    on_intel do
      url "https://github.com/MikkoParkkola/nowifi/releases/download/v0.16.4/nowifi-darwin-amd64.tar.gz"
      sha256 "1b5e7fc79a7fd56f453574432e9a13835c06a0e76de7f4397bffb75473a3c01a"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/MikkoParkkola/nowifi/releases/download/v0.16.4/nowifi-linux-arm64.tar.gz"
      sha256 "a2b667b29371a42132dce30a0c5d2d01f92d53f8f246f9c1e9caed2f8170f849"
    end
    on_intel do
      url "https://github.com/MikkoParkkola/nowifi/releases/download/v0.16.4/nowifi-linux-amd64.tar.gz"
      sha256 "6e3646d7659b9965cde9b773cfc385380e250d70889f33e6125aa2c19b018eba"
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
