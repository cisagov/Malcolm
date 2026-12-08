# <a name="Components"></a>Components

Malcolm leverages the following excellent open source tools, among others:

* [Arkime](https://arkime.com/) (formerly Moloch) - for PCAP file processing, browsing, searching, analysis, and carving/exporting. [Arkime](arkime.md#Arkime) consists of two main components:
    * [capture](https://github.com/arkime/arkime/tree/master/capture) - a tool for traffic capture and offline PCAP parsing with metadata insertion into OpenSearch
    * [viewer](https://github.com/arkime/arkime/tree/master/viewer) - a browser-based interface for data visualization and payload analysis
* [OpenSearch](https://opensearch.org/) - a search and analytics engine for indexing and querying network traffic session metadata ([Elasticsearch](opensearch-instances.md#OpenSearchInstance) is also supported)
    * [OpenSearch Dashboards](https://opensearch.org/docs/latest/dashboards/index/) - for creating additional ad-hoc [visualizations, dashboards, and reports](dashboards.md#Dashboards) beyond those provided by Arkime Viewer ([Kibana](https://www.elastic.co/kibana) is also supported)
        * [Vega](https://vega.github.io/vega/) is used to create many of Malcolm's custom visualizations in Dashboards
    * OpenSearch [anomaly detection engine](https://opensearch.org/docs/latest/observing-your-data/ad/index/) - for detecting [anomalies](anomaly-detection.md#AnomalyDetection) in network traffic in near-real time using [Random Cut Forests (RCF)](https://api.semanticscholar.org/CorpusID:927435)
    * [OpenSearch ML Commons](https://opensearch.org/docs/latest/ml-commons-plugin/) plugin - for machine-learning-powered search using pretrained models provided by OpenSearch, uploading custom models, or connecting to externally hosted models
    * [OpenSearch Alerting](https://opensearch.org/docs/latest/monitoring-plugins/alerting/index/) plugin - for monitoring logs and creating [alerts](alerting.md#Alerting) based on thresholds or other triggers
* [Logstash](https://www.elastic.co/products/logstash) and [Filebeat](https://www.elastic.co/products/beats/filebeat) - for ingesting, parsing, enriching, and indexing [Zeek](https://www.zeek.org) [log files](https://docs.zeek.org/en/stable/script-reference/log-files.html) into OpenSearch
* [Zeek](https://www.zeek.org) - a network analysis framework and IDS
* [Suricata](https://suricata.io/) - an IDS and threat detection engine
* [netsniff-ng](http://netsniff-ng.org/) or [tcpdump](https://www.tcpdump.org/) - for simpler capture-only deployments where initial traffic parsing and metadata forwarding are not required
* [Strelka](https://target.github.io/strelka/#/) - a real-time, container-based file scanning system used for threat hunting, threat detection, and incident response (used for scanning files [extracted by Zeek](file-scanning.md#ZeekFileExtraction))
    - [Yara](https://github.com/VirusTotal/yara) - a tool used to identify and classify malware samples
    - [Capa](https://github.com/fireeye/capa) - a tool for detecting capabilities in executable files
    - [ClamAV](https://www.clamav.net/) - an antivirus engine
* [Threat intelligence feeds](zeek-intel.md) - indicators of compromise can be pulled from [MISP](zeek-intel.md#ZeekIntelMISP), [TAXII](zeek-intel.md#ZeekIntelSTIX), [Google](zeek-intel.md#ZeekIntelGoogle), and [Mandiant](zeek-intel.md#ZeekIntelMandiant) for use with the [Zeek intelligence framework](zeek-intel.md#ZeekIntel)
* [CyberChef](https://github.com/gchq/CyberChef) - a "Swiss Army Knife" data conversion tool
* [evtx](https://github.com/omerbenamram/evtx) - a fast and safe parser for the Windows XML Event Log (EVTX) format
* [FilePond](https://pqina.nl/filepond/) - for uploading PCAP files and Zeek logs for processing
* For application containerization and orchestration enabling simple, reproducible deployment of Malcolm and coordination of its components, either of the following may be used for local deployment ([details](quickstart.md#DockerVPodman)):
    - [Docker](https://www.docker.com/)
    - [Podman](https://podman.io/)
        - Note: when using rootless Podman, Malcolm cannot perform [traffic capture on local network interfaces](live-analysis.md#LocalPCAP), though it can accept metadata forwarded from a [network sensor appliance](live-analysis.md#Hedgehog)
* For distributed or cloud deployment, Malcolm can be deployed on [Kubernetes](kubernetes.md#Kubernetes) (on-prem or, for example, on [AWS](aws.md#AWSEKSAuto)) using the [Malcolm Helm chart](https://github.com/idaholab/Malcolm-Helm)
* [NetBox](https://netbox.dev/) - a suite for modeling and documenting modern networks; used to [enrich](asset-interaction-analysis.md#AssetInteractionAnalysis) network log data with asset inventory information
* [PostgreSQL](https://www.postgresql.org/) - a relational database used for storing configuration and state for several Malcolm components
* [Valkey](https://valkey.io/) - an in-memory data store for caching session information for various Malcolm components
* [Keycloak](https://www.keycloak.org/) - an identity and access management (IAM) tool
* [OpenResty](https://openresty.org/) - a dynamic web platform based on [Nginx](https://nginx.org/) and [LuaJIT](http://luajit.org/) for HTTPS and reverse proxying Malcolm components
* [nginx-auth-ldap](https://github.com/kvspb/nginx-auth-ldap) - an LDAP authentication module for Nginx
* [Fluent Bit](https://fluentbit.io/) - for forwarding metrics to Malcolm from [network sensors](live-analysis.md#Hedgehog)
* [Mark Baggett](https://github.com/MarkBaggett)'s [freq](https://github.com/MarkBaggett/freq) - a tool for calculating entropy of strings (e.g., domain names observed in DNS traffic)
* These YARA rulesets:
    * [advanced-threat-research/Yara-Rules](https://github.com/advanced-threat-research/Yara-Rules)
    * [bartblaze/Yara-rules](https://github.com/bartblaze/Yara-rules)
    * [elastic/protections-artifacts](https://github.com/elastic/protections-artifacts)
    * [eset/malware-ioc](https://github.com/eset/malware-ioc)
    * [kevoreilly/CAPEv2](https://github.com/kevoreilly/CAPEv2)
    * [Neo23x0/signature-base](https://github.com/Neo23x0/signature-base)
    * [reversinglabs/reversinglabs-yara-rules](https://github.com/reversinglabs/reversinglabs-yara-rules)
    * [SEKOIA-IO/Community](https://github.com/SEKOIA-IO/Community)
    * [volexity/threat-intel](https://github.com/volexity/threat-intel)
* These [Zeek packages]({{ site.github.repository_url }}/blob/{{ site.github.build_revision }}/zeek/scripts/zeek_install_plugins.sh):
    * Amazon.com, Inc.'s [ICS protocol](https://github.com/amzn?q=zeek) analyzers
    * Andrew Klaus's [Sniffpass](https://github.com/cybera/zeek-sniffpass) plugin for detecting cleartext passwords in HTTP POST requests
    * Andrew Klaus's [zeek-httpattacks](https://github.com/precurse/zeek-httpattacks) plugin for detecting noncompliant HTTP requests
    * Aashish Sharma's [nfs2root](https://github.com/initconf/nfs2root) plugin for detecting [CVE-2026-99362](https://opensec.in/blog/nfs2root-cve-2026-99362)
    * [CERT.LV](https://cert.lv/en/about-us)'s (the Cyber Incident Response Institution of the Republic of Latvia) [spicy-iec104 parser](https://github.com/cert-lv/spicy-iec104), which is a fork of [George Makrakis](https://github.com/georgemakrakis)' work.
    * [ICS protocol analyzers](https://github.com/cisagov/ICSNPP) for Zeek published by Idaho National Lab and DHS CISA
    * Numerous packages from [Corelight, Inc.](https://github.com/corelight)
    * FoxIO's [JA4+](https://blog.foxio.io/ja4%2B-network-fingerprinting) network fingerprinting algorithms. JA4+ algorithms (used by the Zeek and Arkime components of Malcolm) have licensing requirements under the [FoxIO License](https://github.com/FoxIO-LLC/ja4/blob/main/LICENSE). See also the [FoxIO license FAQ](https://github.com/FoxIO-LLC/ja4/blob/main/License%20FAQ.md#open-source-combinations).
    * Johanna Amann's [CVE-2020-0601](https://github.com/0xxon/cve-2020-0601) ECC certificate validation plugin and [CVE-2020-13777](https://github.com/0xxon/cve-2020-13777) GnuTLS unencrypted session ticket detection plugin
    * John B Joseph's [zeek-slmp parser](https://github.com/Johnbjoseph-cybersec/zeek-slmp) for SLMP (SeamLess Message Protocol), the message protocol used by Mitsubishi Electric MELSEC controllers and other SLMP-compatible devices.
    * Lexi Brent's [EternalSafety](https://github.com/0xl3x1/zeek-EternalSafety) plugin
    * MITRE Cyber Analytics Repository's [Bro/Zeek ATT&CK®-Based Analytics (BZAR)](https://github.com/mitre-attack/bzar) scripts
    * NCSA's [bro-is-darknet](https://github.com/ncsa/bro-is-darknet) and [bro-simple-scan](https://github.com/ncsa/bro-simple-scan)
    * [ATT&CK-based Control-system Indicator Detection (ACID)](https://github.com/cisagov/acid) indicators from DHS and MITRE
    * Salesforce's [gQUIC](https://github.com/salesforce/GQUIC_Protocol_Analyzer) analyzer
    * Sandia National Laboratories' [gait](https://github.com/sandialabs/gait) scripts, which add TCP/IP attributes and TCP, TLS and SSH timing to `conn.log`, `ssl.log` and `ssh.log` for profiling endpoints and proxies
    * Seiso's [zeek-kafka](https://github.com/SeisoLLC/zeek-kafka), a Zeek log writer that publishes to Kafka
    * Zeek's [Spicy](https://github.com/zeek/spicy) plugin framework
* [GeoLite2](https://dev.maxmind.com/geoip/geoip2/geolite2/) - Malcolm includes GeoLite2 data created by [MaxMind](https://www.maxmind.com)
* [Debian Live](https://www.debian.org/devel/debian-live/) - the framework used to build the x86_64 [installer ISOs](malcolm-iso.md#ISO) and the [Raspberry Pi sensor image](hedgehog-raspi.md#HedgehogRaspiBuild)

![Malcolm Components](./images/malcolm_components.png)
