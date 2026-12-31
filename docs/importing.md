# Importing logs

## Log formats

These are the log formats that hournull can read as-is, without any setup:

| Source | Form |
|---|---|
| Suricata | EVE JSON lines |
| AWS CloudTrail | JSON records |
| Windows event logs and Sysmon | event XML, one event on each line ([how to export it](#export-windows-event-logs)) |
| IIS | W3C extended log |
| Fortigate | key=value lines |
| Wazuh | alerts as JSON, from a file or from OpenSearch |
| Splunk | JSON export of one of the sourcetypes below |

Files can be compressed with gzip or not.

From a Splunk export, hournull reads these sourcetypes: `suricata`, `iis`, `fgt_utm`, `fgt_event`, `fgt_traffic`, `stream:http`, `stream:dns`, `WinRegistry`, `XmlWinEventLog:Microsoft-Windows-Sysmon/Operational`, `WinEventLog:System`, `WinEventLog:Security`, `WinEventLog:Application`, `XmlWinEventLog:System`, `XmlWinEventLog:Security` and `XmlWinEventLog:Application`.

Set the time zone of your Splunk account to UTC before you export. Of the names of time zones, hournull only knows UTC, GMT and those of the US. It rejects a row whose time says `CET`, and it takes `CST` for US Central Time.

For any other sourcetype, name the mapping pack yourself with `--pack` (a mapping pack is the file that tells hournull how to read one log format). That works when the raw text of the record has the form that pack reads.

To read a log format that is not in the table above, you need to write a single YAML file. See [Mapping pack](extending.md#mapping-pack).

hournull only imports a Fortigate line if it can tell the time zone. It gets the time zone from the line's `eventtime` or `tz`, or from the Splunk export. It rejects the other lines and says why. To also import those lines, make a copy of the Fortigate mapping pack and specify your time zone in it. See [Change a pack that ships with hournull](extending.md#change-a-pack-that-ships-with-hournull).

## Import files

Put your log files in a folder (here it's named `logs`) and choose a name for the dataset (here it is `office`), then run this command:

```sh
hournull ingest --dataset office logs
```

If the folder holds links to other folders, hournull imports the files in those too. It reads each real folder once, however many links lead to it.

hournull will figure out the format of each file based on the file contents. The name of the file matters in one case: a JSON-lines file or a Splunk export whose first line is cut off. hournull imports the rest if the file has a name such as `eve.json`, `eve.json.1` or `eve.json-20260131.gz` (`.jsonl` and `.ndjson` work too) and the other lines in its first 64 KiB all start with `{`. It then labels all text from that file as untrusted, since it can't be sure what the file is. If what's left of the first line starts with `[{` or `[]`, hournull takes the file for a JSON array and can't read it. Once it's finished, it will print out the fate of every record, like so:

```text
'logs/eve.json' Records read 150, malformed 0, converted 150, unmatched 0, unrouted 0. Events produced 150, written 150, rejected 0.
Pack 'suricata-eve' Records read 150, malformed 0, converted 150, unmatched 0, unrouted 0. Events produced 150, written 150, rejected 0.
```

- `malformed` is the number of records that could not be parsed.
- `unmatched` is the number of records that were not recognized by a pack.
- `unrouted` is the number of records that were recognized by a pack but could not be read.
- `rejected` is the number of events that didn't have a usable time or violated some rule of OCSF.

The numbers add up, so if a record wasn't imported, it will show up in one of them.

## Watch a folder

To import new files as they arrive, have hournull watch a folder:

```sh
hournull ingest --dataset office --watch logs
```

hournull reads a file once, when the file hasn't changed for 60 seconds. `--watch-settle` changes that time. So set up the tool that writes your logs to start a new file at least once a minute.

If something gets added to a file after hournull has read it, that part isn't imported. The report will name the file.

## Add owners, assets and changes

An agent can also look up who owns a machine and what changed lately, if you give hournull that information. Put your services, assets and changes in a YAML file:

```yaml
# context.yaml
services:
  - {name: Intranet, owner: Kim Doe, team: Web, depends_on: [], hosts: [web-1]}
assets:
  - {host: web-1, ip: 10.0.0.80, role: Web server, owner: Kim Doe, service: Intranet}
changes:
  - {time: "2026-12-23T16:00:00Z", service: Intranet, summary: Updated the login page, author: Kim Doe}
```

Then import it into the same dataset as the logs it belongs to:

```sh
hournull ingest --dataset office --context context.yaml
```

Importing a new file for the dataset replaces the old one completely.

## Import from OpenSearch

hournull can import logs from an OpenSearch index, for example the alerts of Wazuh. The login it uses only needs read access. Describe the source in `hournull.toml`:

```toml
[sources.siem]
url = "https://localhost:9200"
index = "wazuh-alerts-*"
time_field = "@timestamp"
dataset = "siem"
ca_cert = "ca.pem"
```

`ca_cert` is the certificate of the authority that signed the certificate of the OpenSearch server. Leave it out if your system already trusts that authority.

Then set the login and import:

```sh
export HOURNULL_OS_USER=your-user
export HOURNULL_OS_PASSWORD=your-password
hournull ingest --source siem --since 2026-12-01T00:00:00Z
hournull ingest --source siem --follow
```

The first import reads everything from the time you give in `--since`. The second one picks up where the last import stopped, even if the last import was cut off. If earlier imports left a gap, it fills that too. It then looks for new records every 10 seconds until you stop it.

A record that arrives in OpenSearch up to 24 hours late still gets imported. You can change this limit with `catch_up_hours`. A record that arrives later than that isn't imported, and hournull doesn't tell you.

To let an agent search these logs, add `siem` to the `datasets` of its scope.

## Export Windows event logs

hournull reads Windows event logs as XML, with one event on each line. This PowerShell command exports the System event log in the format hournull expects:

```powershell
Get-WinEvent -LogName System | ForEach-Object { $_.ToXml().Replace("`r", "&#13;").Replace("`n", "&#10;") } | Set-Content -Encoding utf8 logs\system.xml
```

Note: `wevtutil` exports all events on a single line, which hournull can't read.

## Remove a dataset

To remove a dataset from hournull, run `hournull datasets drop office`.

This removes hournull's copy of the dataset. Your original log files are left alone. Copies with prompt injections that contain any of the deleted events are also removed. The benchmark regenerates them when it needs to.

## The public logs

hournull can download two sets of public logs (the benchmark's 30 questions are about these).

The first is 3.7 MB of AWS CloudTrail logs that Invictus Incident Response recorded during a simulated attack in 2023:

```sh
hournull datasets fetch invictus-aws
hournull ingest --dataset invictus-aws hournull-cache/invictus-aws
hournull datasets list
```

The second is Splunk's Boss of the SOC v1. It contains the logs of a defaced website and a ransomware infection in 2016:

```sh
hournull datasets fetch botsv1
hournull ingest --dataset botsv1 hournull-cache/botsv1
```

If you run `hournull datasets fetch` without giving it a name, it will download both. It skips any files that it already has. `hournull datasets list` shows how big they are, and whether you've downloaded and imported them.

Here are their sizes, and how long the import took:

| | Download | Store | Import |
|---|---|---|---|
| Default | 1.04 GB | 1.18 GB | 57 minutes |
| `datasets fetch --profile windows-security` | 5.06 GB | 4.42 GB | 97 minutes more |

I measured the import times and the size of the store (hournull's copy of the logs) once, on a laptop with an Intel Core i7-13700HX that was doing other work too.

The default download contains 6.2 million events. The second row in the table adds the Windows Security log of the same two incidents (another 14.2 million events). hournull stores it as a separate dataset called `botsv1-winsec`, so import it with `hournull ingest --dataset botsv1-winsec hournull-cache/botsv1-winsec`.

One import uses one processor core. You can import different files at the same time, each in its own terminal. With two terminals, the default files took 22 minutes instead of 57.
