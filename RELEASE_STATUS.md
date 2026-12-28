# Certificazione WURA e NRA

**PASS tecnico nel perimetro concordato.** Il ramo è stato ricostruito dai pacchetti conservati dopo la perdita del checkout. I commit storici 45bca2e e 7f38644 sono riferimenti documentali. La decisione riguarda le build e le funzioni indicate qui sotto.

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

## Verifiche di distribuzione

Sul commit GitHub 04f33298cb8cbb333746b6a174d244b57dfb663a sono passati Ubuntu e Windows nel run 52396251421. L’archivio sorgente privato associato al commit ha SHA-256 96c482418dc89eeb53f070b816865634adc445bc6b22bdb6a958faa4114e3fa4. I 137 file estratti corrispondono all’albero locale. Verificati CRC dello ZIP, copertura e hash del manifest, CRLF dei launcher e integrità dei payload.

Il run 52397583476 sul commit e36ddce74502c3955287d75ee1e572bab58aa27c ha superato i job Ubuntu, Windows e confezionamento. I 20 scenari RestoreHealth e DISM/SFC sono simulazioni su CMD Windows. Lo ZIP prodotto dalla CI è stato scaricato, estratto e verificato separatamente. Una copia alterata del BAT è stata rifiutata in un test di confezionamento. Le modifiche successive a quel run riguardano la documentazione e il suo manifest.

## Perimetro della pubblicazione

- Il ripristino effettivo di un Component Store danneggiato è fuori dal perimetro certificato.
- Il reset Winsock opzionale di WURA ha restituito successo su Windows 11, con connettività verificata dopo il riavvio. L’equivalenza completa del catalogo rimane fuori dal collaudo.
- Il titolare ha confermato i diritti di redistribuzione sotto MIT. L’archivio è riconducibile alla CI GitHub tramite commit, run e digest. Il pacchetto rimane privo di firma dell’autore e WURA va avviato da una directory locale fidata.
