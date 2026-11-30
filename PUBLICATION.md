# Publiceringspolicy

Detta repo är publikt. Inga privata installationsexporter, backuper, personuppgifter, tokens, privata nycklar eller verkliga lokala inställningar får checkas in. Testdata måste vara syntetiska. Användningsspecifika recept och specialskrivare får inte ingå i produktionskoden.

`PUBLICATION-MANIFEST.json` är en uttryckligt granskad förteckning över publicerbara filer och deras SHA-256. En ändrad, tillagd eller borttagen fil stoppar valideringen tills ändringen har granskats och manifestet avsiktligt uppdaterats. Manifestet innehåller inte självreferens. Det ska inte genereras om automatiskt i CI. Granska hela diffen innan push till GitHub, även i en PR: en offentlig commit kan inte göras privat i efterhand genom att ta bort en fil. En statisk kontroll kan inte hitta alla personuppgifter eller hemligheter.

Produktionsmoduler måste också finnas i en separat explicit tillåtelselista. Kontrollen blockerar otillåtna sökvägar, binärt innehåll och vissa välkända credentialformat. Ändringar av kontrollen eller manifestet kräver samma manuella granskning som övrig kod. Ingen privat denylist ska läggas in i detta repo.

Validering är läsrättighetsbegränsad. `Publish HADC Companion` körs manuellt från `main`, först efter godkänd validering. GHCR-bilder signeras via den befintliga byggmekanismen. Återanvänd aldrig en versionstagg för en annan källkod. En användare måste vänta på grönt publiceringsflöde innan en uppgradering genomförs. GitHub Actions är inte ett bevis för Supervisor-acceptans i en verklig HAOS-installation.
