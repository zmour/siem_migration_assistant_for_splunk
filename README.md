# SIEM Migration Assistant for Splunk

**Download:** [siem_migration_assistant_for_splunk-1.0.0.tgz](https://github.com/zmour/siem_migration_assistant_for_splunk/releases/latest)

![Overview, with demo data](.github/overview.png)

Reads the detection rules of Microsoft Sentinel, Elastic or QRadar, finds the equivalent that Splunk already ships, translates simple KQL into SPL, and shows what is left to write.

- Version: 1.0.0
- Author: Ali Zemour (ali.zemour@gmail.com)
- Needs: the exported rules of Microsoft Sentinel, Elastic or QRadar
- The 3D chart needs Splunk Cloud Platform 10.1.2507 or Splunk Enterprise 10.2, or later

## Install

Install it on the search head that runs your detections. Upload the export with the source type `siem:rules:export`, then run the report "SM Collect - Imported rules".

## What it writes

Rules, decisions and history, in the KV store of the app. It creates and changes no detection.

## Limits

- The match is a proposal: names, techniques and values are compared, not the meaning.
- Joins, sub-queries, EQL and ES|QL are not translated.
- QRadar gives no logic in its API: only names are compared.

Third party: Splunk SDK for Python (Apache 2.0), in lib/splunklib.

## Third-party content

three.js (MIT), see LICENSES/three.txt

## Indexes

The searches look in these indexes. Change the macro in Settings, Advanced search, Search macros, if your data is elsewhere.

- sm_source: index IN (main)

## License

Apache-2.0. Bundled libraries keep their own license.

## Release notes 1.0.1

- Fixed: the bundled Python libraries now work with both Python 3.9 and Python 3.13. Version 1.0.0 failed to start on Python 3.9.

## Screenshots

The values are samples.

![Overview](.github/screenshots/1_overview.png)

![Decide](.github/screenshots/2_decide.png)

![Rules](.github/screenshots/3_rules.png)

![Guide](.github/screenshots/4_guide.png)
