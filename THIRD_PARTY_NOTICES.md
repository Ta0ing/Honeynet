# Third-Party Notices

Honeynet includes or references third-party software and imported data. The repository-level PolyForm Noncommercial License 1.0.0 (which prohibits commercial use without prior written authorization from Ta0ing) applies only to original Honeynet code. It does not replace, restrict, or grant rights under any third-party license.

Copyright, trademark, patent, attribution, source-disclosure, and redistribution obligations imposed by third-party licenses remain in effect. Distributors of source or binaries must retain the complete applicable upstream license texts, copyright notices, and `NOTICE` files. This inventory is not a substitute for those texts.

## Go direct dependencies

Versions below are taken from `go.mod`.

| Component | Version | License |
|---|---:|---|
| `github.com/ClickHouse/clickhouse-go/v2` | 2.40.3 | Apache-2.0 |
| `github.com/gin-contrib/cors` | 1.7.6 | MIT |
| `github.com/gin-gonic/gin` | 1.10.1 | MIT |
| `github.com/go-sql-driver/mysql` | 1.8.1 | MPL-2.0 |
| `github.com/golang-jwt/jwt/v5` | 5.2.2 | MIT |
| `github.com/google/uuid` | 1.6.0 | BSD-3-Clause |
| `github.com/gorilla/websocket` | 1.5.3 | BSD-2-Clause |
| `github.com/ipipdotnet/ipdb-go` | 1.3.3 | Apache-2.0 |
| `github.com/klauspost/compress` | 1.20.2 | BSD-3-Clause |
| `golang.org/x/crypto` | 0.61.0 | BSD-3-Clause |
| `golang.org/x/image` | 0.45.0 | BSD-3-Clause |
| `golang.org/x/net` | 0.64.0 | BSD-3-Clause |
| `golang.org/x/sys` | 0.51.0 | BSD-3-Clause |
| `gopkg.in/yaml.v3` | 3.0.1 | MIT AND Apache-2.0; includes Canonical Ltd. NOTICE |
| `gorm.io/datatypes` | 1.2.7 | MIT |
| `gorm.io/driver/mysql` | 1.6.0 | MIT |
| `gorm.io/driver/sqlite` | 1.6.0 | MIT |
| `gorm.io/gorm` | 1.30.1 | MIT |

Transitive versions and their integrity hashes are recorded in `go.sum`. Their upstream license texts and notices remain controlling.

## Web direct dependencies

Exact installed versions below are taken from `web/package-lock.json`.

| Component | Version | License |
|---|---:|---|
| `@arco-design/web-react` | 2.66.16 | MIT |
| [`@earendil-works/pi-agent-core`](https://github.com/earendil-works/pi/tree/v1.10.0/packages/agent) | 1.10.0 | MIT |
| [`@earendil-works/pi-ai`](https://github.com/earendil-works/pi/tree/v1.10.0/packages/ai) | 1.10.0 | MIT |
| `@tanstack/react-query` | 5.101.4 | MIT |
| `axios` | 1.22.0 | MIT |
| `dayjs` | 1.11.21 | MIT |
| `react` | 18.3.1 | MIT |
| `react-dom` | 18.3.1 | MIT |
| `react-router-dom` | 7.18.7 | MIT |
| `zustand` | 5.0.14 | MIT |
| `@types/react` | 18.3.31 | MIT |
| `@types/react-dom` | 18.3.7 | MIT |
| `@vitejs/plugin-react` | 4.7.0 | MIT |
| [`playwright-core`](https://github.com/microsoft/playwright/tree/v1.61.1/packages/playwright-core) | 1.61.1 | Apache-2.0 |
| `typescript` | 5.8.3 | Apache-2.0 |
| `vite` | 6.4.6 | MIT |

The Pi and TypeBox notices are in `web/public/assets/licenses/pi.txt` in the source tree and `web/dist/assets/licenses/pi.txt` in the Server package. The console serves them at `/assets/licenses/pi.txt`. Playwright runs only in the browser test suite.

The lockfile also contains transitive packages under MIT, Apache-2.0, BSD, ISC, CC-BY-4.0, and other licenses. A distributor must generate and retain the complete notice inventory for the exact lockfile used to build a release.

## Static Web packs and pure-Go personas (v1.1.0)

Honeynet v1.1.0 distributes 67 real multi-resource static Web packs under `honeypot-templates-server/services/` (each accompanied by strict JSON `.res` response metadata) together with 22 pure-Go cloud-native, enterprise, AI, and SSL-VPN personas (6 cloud-native: `k8s-apiserver`, `docker-registry`, `spring-actuator`, `nacos`, `xxl-job`, `minio-console`; 16 enterprise/AI/observability/MQ/IAM/SSL-VPN: `ollama`, `vllm-gateway`, `dify`, `langflow`, `harbor`, `etcd`, `consul`, `vault`, `grafana`, `prometheus`, `rabbitmq`, `activemq`, `sonarqube`, `nexus`, `keycloak`, `fortigate-sslvpn`). The packs omit tracking beacons, captured sessions, original request logs, executable attachments, and operator credentials.

Product names and marks identify the simulated services. Their owners retain all rights in those names and marks. Distributors must verify redistribution rights and retain applicable upstream notices for every static Web resource pack included in a release. Incoming traffic and records collected during operation can contain sensitive data.

## Passive detection rules

The Server package retains imported YARA rules from `cve-rules-decrypted/Yara/` for passive event matching. The v1.1.0 distribution omits the original JSON request and response examples included in older collections.

The retained rules have no collection-wide license or provenance record in this repository establishing redistribution permission. The Honeynet noncommercial license does not relicense these rules. Retain any per-file attribution and license notices. Before redistribution, establish and document authorship, source, applicable terms, modification history, and permission for each included rule. Remove material for which those rights cannot be established.

## Optional geolocation data

The v1.1.0 packages omit the IPIP city database. Operators who enable geolocation must obtain and install a database separately under the data provider's terms. The Apache-2.0 license listed above for the `ipdb-go` reader covers the software and grants no rights to the database.

## Historical product snapshots

Earlier collections included imported third-party product pages and static assets. The following inventory applies to copies of those older materials. Those collections had no directory-wide license, provenance manifest, or redistribution grant in this repository.

Embedded declarations identified in historical files included the following.

- Apache-2.0 material, including Apache Tomcat files and OpenWrt LuCI resources.
- GPL material, including Joomla, Poste, Zabbix, Zimbra, and JXON files. One historical jQuery EasyUI file stated only “Licensed under the GPL terms” without identifying a GPL version.
- MIT and dual MIT/GPL components such as jQuery-related plugins, Bootstrap, Vue, classnames, normalize.css, and RequireJS.
- Material marked “All Rights Reserved”, “VMware Confidential”, “Licensed Materials - Property of IBM”, or subject to an Atlassian end-user agreement. Similar copyright assertions appeared in Microsoft, Intel, Hikvision, Synology, Oracle, Nagios, NSFOCUS, Sangfor, and other product snapshots.

The Honeynet noncommercial license does not relicense these historical files. A notice cannot supply missing redistribution permission. Anyone redistributing a historical collection or release must establish the right to redistribute each included file and satisfy all applicable license-text, notice, source-offer, and attribution obligations. These obligations also apply to any separately retained copies. Remove material for which those rights cannot be established.

## Trademarks

Product names, logos, screenshots, and trade dress remain the property of their respective owners. Their presence does not imply affiliation, sponsorship, or endorsement.
