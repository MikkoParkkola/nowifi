# frozen_string_literal: true

# Cask for the nowifi menubar app bundle. The sha256 is the Nowifi.app.tar.gz
# hash from the release's checksums.sha256 for the cask's version.
cask "nowifi" do
  desc "Captive-portal escape and WPA recovery toolkit (menubar app)"
  homepage "https://github.com/MikkoParkkola/nowifi"
  version "0.18.0"
  sha256 "e30d4ab6d864b3a4b618729fa06d7d68e06547161c7d5b8db66bcd617712e129"

  livecheck do
    url "https://github.com/MikkoParkkola/nowifi/releases"
    strategy :github_latest
  end

  url "https://github.com/MikkoParkkola/nowifi/releases/download/#{version}/Nowifi.app.tar.gz"
  app "Nowifi.app"

  caveats <<~EOS
    The app is ad-hoc signed; install with --no-quarantine if Gatekeeper blocks
    first launch. Launch the menubar UI with `nowifi menubar`.
  EOS
end
