# nowifi v0.18.1

A small fix to the anonymous daily count. Nothing changes in how nowifi connects.

- The daily heartbeat counts as sent only once it has arrived. A quick command, or a run without a connection, used to use up the day. No command waits longer.
- Technique counts include runs made earlier on the day of a report, and a report cut off halfway no longer counts the same day twice.

What is sent did not change: an install id, the day it was created, a shared machine id, the version, the OS and architecture, and technique names with counts. Set `NO_TELEMETRY`, `DO_NOT_TRACK` or `NOWIFI_NO_TELEMETRY` to send nothing.

Everything new in 0.18 is in the [0.18.0 notes](https://github.com/MikkoParkkola/nowifi/releases/tag/v0.18.0).

```bash
brew upgrade nowifi
```
