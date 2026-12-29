# typed: strict
# frozen_string_literal: true

# Formula for the nowifi CLI binary releases.
class Nowifi < Formula
  desc "Captive portal bypass and Wi-Fi password recovery for macOS and Linux"
  homepage "https://github.com/MikkoParkkola/nowifi"
  version "0.18.1"
  license "AGPL-3.0-or-later"

  on_macos do
    on_arm do
      url "https://github.com/MikkoParkkola/nowifi/releases/download/v0.18.1/nowifi-darwin-arm64.tar.gz"
      sha256 "482edc7c7c9b8374919def1639b4fb90d5897a1a1da2fdb763451707c9544cb2"
    end
    on_intel do
      url "https://github.com/MikkoParkkola/nowifi/releases/download/v0.18.1/nowifi-darwin-amd64.tar.gz"
      sha256 "45c16bcff70b98b628506bfa691dcfdf705dcfbeb8c87d62d94e3d391cdc3772"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/MikkoParkkola/nowifi/releases/download/v0.18.1/nowifi-linux-arm64.tar.gz"
      sha256 "90265af58affe5989ae337778f3d9eba83e31ba01cfb64c50f4f8bd2aabc91af"
    end
    on_intel do
      url "https://github.com/MikkoParkkola/nowifi/releases/download/v0.18.1/nowifi-linux-amd64.tar.gz"
      sha256 "6527e0b71836ceaef21603df2ef60178bff03d7cb9a474e4b16c025e2796b4b2"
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
