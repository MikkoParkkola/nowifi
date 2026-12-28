# typed: strict
# frozen_string_literal: true

# Formula for the nowifi CLI binary releases.
class Nowifi < Formula
  desc "WiFi security assessment tool for captive portals and WPA audits"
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

  def install
    # Each tarball contains a single bare binary named nowifi-<os>-<arch>.
    # Pick whatever is in the staging dir and install it as bin/nowifi.
    binary = Dir["nowifi-*"].first
    odie "no nowifi binary in tarball" unless binary
    bin.install binary => "nowifi"
  end

  test do
    assert_match "nowifi", shell_output("#{bin}/nowifi --version")
  end
end
