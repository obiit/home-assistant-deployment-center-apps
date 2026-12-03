# HADC Companion 0.5.7

Companion inventerar Home Assistant, läser godkända källor och verifierar fullbackup. Appens slug är `hadc_companion`. HADC 0.1.191.0 r1 använder version 0.5.7.

Den begränsade filadaptern kräver lokal registrering och signerade förkontroller. I kvalificeringslabbet passerade 158 Pythonfall, inklusive krypterad backup och selektiv återställning. Processuppgradering från 0.5.6 bevarade parning, TLS-identitet och signerad historik. Installation genom Supervisor återstår före beslut om drift.

[Drift och utgivning](DOCS.md) · [Ändringslogg](CHANGELOG.md)
