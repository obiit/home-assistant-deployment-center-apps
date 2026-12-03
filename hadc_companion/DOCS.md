# Drift och utgivning av Companion 0.5.7

## Uppgradering

Kandidaten får inte installeras före godkända publiceringskontroller. Kontrollera aktuell version, förråd, slug, parningsstatus och certifikatets SHA-256. Skapa skyddad backup inklusive appdata och bevara återställningsnyckeln separat. Behåll appens slug och skyddsläge. Avinstallera inte appen före uppgradering.

Efter uppgradering: kontrollera appens startstatus och logg, version, certifikatpin, bibehållen parning och inventering via Desktop. Kontrollera målproben först genom giltig HTTPS till Home Assistant. Aktivera målprobe och beständigt installationsankare separat i appinställningarna. Äldre HTTP-historik saknar därmed fortfarande retroaktivt målbevis. En ny verifierad profil kan skapas efter uttryckligt godkännande. Bevara historiken separat.

**Skrivning är inte en del av denna kandidats praktiska acceptans.** Lämna `enable_file_checkpoint: false`, `file_writer_enrollment: ""` och `approved_source_ids: []` tills särskild kvalificering. Den avgränsade scalar-filadaptern rapporteras som `scalar_revision_v1`. Endast uttryckligen stödda operationer kan behandlas; lokal registrering krävs.

Appen har en skrivbar konfigurationsmontering men kräver en verifierad Supervisor-montering samt separata verkställda AppArmor-profiler. Läsprocessen får inte skriva HA-konfiguration eller läsa brokerns journal. Broker får inte läsa identitetsankaret eller TLS-nyckeln. Ändra inte skyddsläge eller profil vid startfel. Appens privata data och backupnycklar hanteras som känsliga uppgifter. Publicera aldrig data från `/data` eller Home Assistants konfiguration.

## Utgivning

Det privata Work-underlaget innehåller byggskriptet `tools/companion/release.sh` för lokala arkitekturbyggen. I det separata publika appförrådet körs `python3 tools/publication_guard.py` från dess rot. GitHub Actions validerar källkod, båda arkitekturerna och kernelisolering i en disponibel CI-miljö. Normal Supervisor-installation är ett separat acceptansprov; CI är inte HAOS. Publiceringsflödet är manuellt och kräver godkänd validering av samma commit. Installera aldrig en version innan publiceringsflödet har verifierat ett anonymt manifest för AMD64 och ARM64.

[Officiell appkonfiguration](https://contributors.home-assistant.io/apps/reference/configuration/) · [AppArmor och skyddsläge](https://contributors.home-assistant.io/apps/guides/security/)
