# frozen_string_literal: true

# Cask for the nowifi menubar app bundle. The sha256 below is a placeholder:
# replace it with the Nowifi.app.tar.gz hash from the release's
# checksums.sha256 when the artifact is published for each version.
cask "nowifi" do
  desc "Captive-portal escape and WPA recovery toolkit (menubar app)"
  homepage "https://github.com/MikkoParkkola/nowifi"
  version "0.17.0"
  sha256 "0000000000000000000000000000000000000000000000000000000000000000" # TODO(release): real sha256 of Nowifi.app.tar.gz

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
