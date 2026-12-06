# 0.5.8 · privat kvalificeringskandidat

Fryst checkpoint 24 för leverans A. Publicerad föregångare är 0.5.7.

- Befintliga Pyscript-moduler kan publicera avgränsade typade listor och attribut med `new_attributes`. Klienten efterläser hela attributordlistan även när huvudvärdet är oförändrat.
- REST-adaptern kan granska avgränsade sensorändringar i ett befintligt GET- eller GraphQL-block. Läsadress, metod och förfrågan bevaras vid installation och återställning.
- Den lokala standardinställningen för skrivning, separat registrering, backup och signerad historik gäller fortsatt.

## Tidigare anteckningar från utvecklingen av denna kandidat

- Avgränsade terminala if/else-block i befintliga Pyscript-hjälpfunktioner och publicerare normaliseras till samma signerade binära effekter; båda grenarna kontrolleras, inklusive identisk ordnad uppsättning publiceringar och lokala värden. Specialtillstånd och numeriskt tvetydiga binära textvärden avvisas. Ingen generell exekvering eller ny skrivauktoritet.

- Befintliga Pyscript-publicerare kan använda avgränsade rena hjälpfunktioner och binära villkorsvärden. Befintliga template-sensorer och kvalificerad template CREATE kan använda motsvarande tvågrensvärden. Ingen generell exekveringsrätt.
- Dubblettkontroll för berörda template-/REST-identiteter omfattar även observerade root-/package-källor. Lokala scope-, backup-, signerings- och efterkontrollgrindar kvarstår.
- Nya binära effekter kräver en klient som förstår båda grenarna. Fullständig SecureTar-, Desktop-, Supervisor- och Pyscript-/HA-runtime-kvalificering återstår. Inga ändrade OS-rättigheter eller standardspärrar.

# 0.5.7 · publicerad föregångare

- Separat signerad filgruppshistorik, begränsade REST/Pyscript-revisioner och template CREATE/UPDATE i samma filgrupp.
- Frånvarobevis, diskbudget och utökade lokala opt-in- och källkontroller.
- Bibehållen slug och protokoll 1. I r1 korrigerades ett läslås. Krypterade SecureTar-arkiv, två arkitekturer, AppArmor och beständig signerad historik vid processuppgradering provades i labb. Installation och uppgradering genom Supervisor återstår.

# 0.5.6 · intern utvecklingskandidat

- Renodlat publikt källträd och generell validering av tillåtna operationer.
- Ingen ny skrivbehörighet, ingen ändring av appidentitet, dataschema eller AppArmor.
- Container- och Supervisor-kvalificering återstår.

# 0.5.5 · intern utvecklingskandidat

- Hårdare kontroll av backupens exakta källtäckning och förbrukning vid beständig journalreservation.
- Separat signerat revisionsformat för oberoende källgrupper, testat isolerat. Den installerade broker-vägen använder fortfarande v1; ingen ny skrivbehörighet eller ändrad AppArmor.
- Inte kvalificerad för publicering eller Supervisor-uppgradering.

# 0.5.4 · intern utvecklingskandidat

- Generell källbunden YAML-nodgranskning och metadata för fler YAML-källor.
- Inga nya skrivbehörigheter. Det befintliga scalar-kontraktet är fortsatt separat.
- Oförändrad appidentitet, protokoll, datalagring och AppArmor.

# 0.5.3 · utvecklingskandidat

- Generella förtroende- och mountkontroller i separat broker_trust-modul.
- Ny explicit file_writer_enrollment; okända registreringsfält ger ingen skrivbehörighet.
- Oförändrad slug, protokoll, dataschema, parning och ankarformat.
- Kräver kvalificerad Desktop och Supervisor före skrivning.

# 0.5.1 · tidigare lokal kandidat

Beständigt opt-in-ankare för målproben. Samma parning, TLS-filer och protokoll 1. Se DOCS.md om nyckelförlust.

# 0.5.0

Ordinarie app med separata AppArmor-profiler, mål- och nyckelbunden registrering, signerade template-revisioner och kontroll av dekrypterade filoriginal i Supervisor-fullbackup. [Driftguide](DOCS.md).

# 0.4.0

- En installerbar Companion med den ordinarie appens identitet, konfigurationsmontering och parning.
- Ett autentiserat adapterbesked redovisar inventering, källgranskning, backup och spärrad filskrivning. En lokal målkorrelerad bedömning redovisar deklarativa filändringar och deras observerade beroenden.
- Samtidig första uppstart skyddas av ett lås. Befintliga TLS-nycklar återanvänds. Ofullständiga eller hårdlänkade identiteter stoppas.
- En portabel transaktionsmotor tar en explicit lokal regel för tillåtna filoperationer. Utvecklingsriggen kan utöva denna mot isolerade konfigurationsfiler. HAOS-skrivisolering återstår.
- Utgivningspaketet använder låsta Python-beroenden för båda stödda arkitekturerna.

# Changelog

## 0.1.3

Verified AppArmor runtime compatibility release.

- Includes the complete S6/AppArmor fixes validated under the actual custom AppArmor profile.
- Explicit read+execute access for S6 script paths.
- Executable mmap permission for Python/shared libraries.
- Read-only access to Companion application code.
- Precise persistent `/data` permissions without granting `dac_override`.
- S6 directory-read rules without the broad AppArmor `file,` permission.
- CI loads the custom AppArmor profile, starts the container under it, verifies HTTPS `/health`, and verifies Home Assistant config remains read-only.
- Native amd64 and aarch64 container smoke tests remain required.
- Protocol remains v1; persistent data schema remains v1.

## 0.1.2

AppArmor runtime compatibility fix.

- Grants explicit read+execute access to S6 shell-script paths under `/package/**` and `/command/**`.
- Restores explicit S6 service/init directory rules alongside the current `/etc/s6-overlay/**` paths.
- Keeps the broad AppArmor `file,` permission deliberately disabled.
- Adds CI coverage intended to start the container under the actual custom AppArmor profile, catching Supervisor-only startup denials before release.
- Home Assistant configuration remains read-only and `.storage` remains explicitly denied.
- Protocol remains v1 and persistent data schema remains v1.

## 0.1.2

S6 shell-script read compatibility fix.

- Allows S6 package and command scripts to be read as well as executed under AppArmor.
- Fixes Supervisor startup failure `/bin/sh: can't open '/package/admin/s6-overlay-3.2.3.0/libexec/preinit': Permission denied`.
- Keeps Home Assistant configuration read-only and preserves explicit `.storage` deny rules.
- Protocol remains v1 and persistent data schema remains v1.

## 0.1.1

Startup compatibility fix.

- Allows the Home Assistant base image S6 entrypoint `/init` through the custom AppArmor profile.
- Adds the supported S6 runtime/service paths required by Home Assistant base images.
- Keeps `homeassistant_config` read-only and preserves the explicit `.storage` deny rules.
- No protocol, data-schema or Home Assistant write-capability change.

## 0.1.0

Initial read-only HADC Companion release.

- Home Assistant App packaging for amd64 and aarch64.
- Read-only `homeassistant_config` mount.
- Static inventory of YAML/includes, packages, blueprints, templates and custom integrations.
- Explicit exclusion of `.storage` and secret values.
- HTTPS API with persistent self-signed identity.
- Time-limited pairing code and hashed Companion bearer-token storage.
- Persistent `/data` state with data-schema version 1.
- Protocol version 1.
- Health endpoint and Home Assistant watchdog support.
- No Supervisor API, Home Assistant API, Docker API, host network or privileged capabilities.
