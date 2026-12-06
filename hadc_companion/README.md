# HADC Companion 0.5.8

Companion inventerar Home Assistant, läser godkända källor och verifierar fullbackup. Appens slug är `hadc_companion`. HADC 0.1.192.0 r2 använder version 0.5.8.

Filadaptern kräver lokal registrering och signerade förkontroller. I testmiljön har kandidaten provats med krypterad backup, två oberoende revisionsgrupper och selektiv återställning. En processuppgradering från 0.5.7 bevarade parning, TLS-identitet och signerad historik. Supervisor-installation och samlad lokal acceptans återstår.

[Drift och utgivning](DOCS.md) · [Ändringslogg](CHANGELOG.md)
