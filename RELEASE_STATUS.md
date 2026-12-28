# Candidato WURA e NRA ricostruito

**NO-GO per il rilascio stabile.** Il ramo è stato ricostruito dai pacchetti conservati dopo la perdita del checkout. I commit storici 45bca2e e 7f38644 sono riferimenti documentali.

## Provenienza

- Base verificata: WURA_NRA_2026-12-22_Engineering_Preview_MIT.zip, SHA-256 f43a85469eadb66dd2ed7df269a18f3d86ed5efb541792d8037340dcf47d7e7e.
- BAT WURA, bridge CMD e verificatore RC73 recuperati dal kit fisico Windows 11 e verificati contro i tre hash del rapporto nativo del candidato 45bca2e. Aggiornati i pin dei due strumenti di verifica.
- Payload NRA recuperato integralmente dal kit del ripristino guidato. Il menu offre diagnostica e guida al ripristino tramite Impostazioni di Windows. Le riparazioni automatiche restano disabilitate.
- Utilità ingegneristiche e altri file recuperati dall’anteprima del 22 dicembre. I nuovi manifest descrivono questo albero. Rapporti originali e checkpoint privati sono custoditi separatamente.

## Prove riutilizzabili

| Ambiente | Verifiche |
| --- | --- |
| Windows 11 fisico 26H2, build 26300.10253 | WURA UAC 1223/0 e prova protetta RC73 7/7. Creazione e verifica del punto con [9]. Reset conservativo nel perimetro SoftwareDistribution, reset avanzato delle due cache e rollback di entrambe con verifiche dopo il riavvio. ScanHealth HEALTHY e singolo passaggio SFC CLEAN. |
| Windows 10 VMware, build 19045 | WURA avvio e UAC nativi e prova protetta RC73 7/7. Reset avanzato e rollback documentati nella baseline con motore invariato. |
| Entrambi | NRA diagnostica e ripristino guidato verificati, con conferma dell’apertura delle Impostazioni e controllo dopo il riavvio. |

## Prove aperte

- Riparazione nativa WURA RestoreHealth con Component Store inizialmente REPAIRABLE e successiva conferma HEALTHY in ambiente isolato.
- Provenienza della distribuzione privilegiata e verifica dei diritti di redistribuzione.
- GitHub Actions sul nuovo commit e verifica dell’asset definitivo. I manifest attestano la coerenza del contenuto.
- Il reset Winsock opzionale di WURA su Windows 11 ha riportato successo e connettività dopo il riavvio. L’equivalenza completa del catalogo rimane una verifica distinta.
