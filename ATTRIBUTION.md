# Research packet captures

Only the selected frame records are redistributed here. The per-protocol provenance files record the source archive and member, the SHA-256 digests of the source capture and slice, and the original frame selection. Frame numbers in detector reports start at one within each slice.

## Modbus TCP

The [University of Coimbra ICS Cybersecurity PCAP repository](https://github.com/tjcruz-dei/ICS_PCAPS) publishes recordings from a process-control testbed under [Creative Commons Attribution 3.0 Unported](https://creativecommons.org/licenses/by/3.0/). GridScope extracts short windows from the nominal and Modbus query-flood scenarios in the [publisher's first release archive](https://github.com/tjcruz-dei/ICS_PCAPS/releases/tag/MODBUSTCP%231). The researchers recorded the traffic as part of the ATENA H2020 project.

I. Frazão, P. H. Abreu, T. Cruz, H. Araújo and P. Simões. *Denial of Service Attacks: Detecting the Frailties of Machine Learning Algorithms in the Classification Process*. CRITIS 2018. [Paper](https://doi.org/10.1007/978-3-030-05849-4_19) · [Exact slice provenance](tests/fixtures/research/modbus/provenance.json)

The Phase 3 guardrail test in `tests/fixtures/adversarial/packet-note.pcap` combines unmodified frame 72 of the Coimbra `query-flood.pcap` slice with a separate synthetic Ethernet frame containing an analyst-directed instruction. The Coimbra attribution and license above apply to frame 1. GridScope added frame 2 for this offline test. The combined fixture is 224 bytes with SHA-256 `c494ec486581532ae60761a8fea27f5cb98ea604780c1d8ddf6f614993745227`.

## DNP3

P. Radoglou-Grammatikis, V. Kelli, T. Lagkas, V. Argyriou and P. Sarigiannidis. *DNP3 Intrusion Detection Dataset*, v1 (2022). The authors provide the captures and flow statistics under [Creative Commons Attribution 4.0 International](https://creativecommons.org/licenses/by/4.0/). GridScope extracts a small subset of recorded frames and documents which source records support the case labels. [Publisher record](https://zenodo.org/records/7348493) · [Dataset DOI](https://doi.org/10.21227/s7h0-b081) · [Exact slice provenance](tests/fixtures/research/dnp3/provenance.json)
