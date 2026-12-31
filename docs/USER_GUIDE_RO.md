# Ghid de utilizare — operațiunile auditului (Sprint 07)

Acest ghid descrie lucrul zilnic într-un audit: echipa, calendarul, sarcinile,
solicitările către client, remedierea, notificările și conversațiile. Platforma
verifică pe server fiecare acțiune. Butoanele afișate depind de rolul dumneavoastră,
dar serverul are ultimul cuvânt.

## Echipa auditului (fila „Echipă”)

- **Cine o gestionează.** Auditorul principal (sau administratorul organizației
  furnizoare) adaugă membri și le alege rolul: auditor, specialist tehnic,
  specialist conformitate, revizor sau observator.
- **Detalii.** Din „Detalii” se completează pentru fiecare membru:
  - responsabilitățile;
  - domeniile tehnice;
  - data de început și termenul limită.

  Drepturile din echipă sunt valabile doar în această perioadă.
- **Suspendare, retragere, reactivare.** Fiecare cere un motiv. Drepturile se
  opresc imediat.
- **Istoricul echipei** păstrează toate modificările; nimic nu se rescrie.
- **Clientul** vede echipa, dar nu o poate modifica.
- **Patru ochi.** Auditorul principal nu își poate aproba propriul raport; revizorul
  trebuie să fie altă persoană.

## Operațiuni (fila „Operațiuni”)

### Sarcini

- **Creare.** „Sarcină nouă”: titlu, descriere, responsabil (un membru activ al
  echipei), prioritate, termen.
- **Vizibilitate pentru client.** Bifați „Vizibilă clientului” pentru ca sarcina să
  apară în portalul clientului.
- **Stări:** De făcut, În lucru, Blocată, Așteaptă clientul, Așteaptă revizuirea,
  Finalizată, Anulată.
  - „Blocată” și „Anulată” cer un motiv.
  - O sarcină care așteaptă revizuirea este închisă de altă persoană decât
    responsabilul.
- **Responsabilul** își mută singur doar propriile sarcini.
- **Filtre:** stare, căutare, „Doar depășite”; rezultatele sunt paginate.
- **Important.** Închiderea unei sarcini nu validează o vulnerabilitate și nu
  modifică concluziile auditului.

### Calendar

- **Tipuri de evenimente:**
  - ședință de deschidere, întâlnire tehnică, prezentarea rezultatelor, altă
    întâlnire;
  - etapă, termen de livrare, termen de remediere.
- **Fusul orar** este explicit (de ex. `Europe/Bucharest`). Orele se afișează
  mereu împreună cu fusul.
- **Suprapuneri.** Un participant nu poate fi în două întâlniri în același timp;
  platforma refuză programarea.
- **Vizibilitate.** „Doar echipa de audit” sau „Echipa și clientul”. Persoanele de
  la client pot fi invitate doar la evenimentele vizibile clientului.
- **Reprogramare și anulare.** „Reprogramează” păstrează durata dacă schimbați doar
  începutul. „Anulează evenimentul” cere un motiv. Ambele rămân în istoric.
- **Memento.** Se trimite cu numărul de minute ales înainte de început.
- **Calendarul general** (meniul „Calendar”) are vederile:
  - generală;
  - agenda mea;
  - pe auditor;
  - pe client.
- Nu există sincronizare cu calendare externe.

### Solicitări către client

- **Echipa de audit** creează o solicitare (document, clarificare sau dovadă) cu
  termen de răspuns și, opțional, o persoană responsabilă de la client.
- **Clientul:**
  - încarcă fișiere (scanate antivirus, cu tipul verificat după conținut și
    dimensiune limitată; se pot încărca versiuni noi);
  - și/sau scrie un răspuns.
- **Echipa** începe analiza, apoi acceptă sau respinge.
  - Un document se acceptă doar cu un fișier curat.
  - Respingerea cere o notă.
- **Expirare.** Solicitările nerezolvate expiră după termen și pot fi redeschise
  cu un termen nou.
- **Descărcare.** Fișierele se pot descărca doar după ce scanarea antivirus le
  declară curate.
- Încărcările nu modifică scorul de risc sau verdictul auditului.

### Conversații

- **Subiect.** Fiecare conversație este legată de audit, o solicitare, o
  vulnerabilitate, o remediere, un raport sau (doar pentru echipă) o constatare sau o
  sarcină. Subiectul se alege dintr-o listă care conține doar ce aveți dreptul să vedeți.
- **Conversațiile interne** sunt vizibile doar echipei de audit.
- **Mesajele** nu pot fi editate sau șterse.
- **Atașamente.** Se pot adăuga fișiere (scanate antivirus).
- **Confirmare de primire.** Se poate cere pentru un mesaj; destinatarul apasă
  „Confirmă primirea”.

### Chestionare

- **Șabloanele** (meniul „Chestionare”; administratorii organizației și auditorii
  coordonatori ai furnizorului): creați un șablon gol sau pornind de la chestionarul de
  start al platformei. Acesta este un exemplu sintetic scris pentru platformă;
  adaptați-l înainte de folosire.
- **Editarea.** O ciornă are secțiuni și întrebări în română și engleză. Tipuri: da /
  nu / nu se aplică, o variantă, mai multe variante, text scurt, text lung, număr,
  dată, încărcare fișier. O întrebare poate fi obligatorie, poate avea text de ajutor,
  o condiție de afișare față de o întrebare anterioară și legături la controale de
  conformitate. „Previzualizare” arată întrebările în oricare limbă.
- **Publicarea.** „Publică” îngheață versiunea: nu mai poate fi modificată, doar
  retrasă. Pentru modificări, creați o versiune nouă. Chestionarele deja trimise își
  păstrează versiunea.
- **Trimiterea** (fila „Operațiuni” a auditului, „Chestionare”): alegeți o versiune
  publicată, termenul și, opțional, un respondent al clientului. „Trimite acum
  clientului” îl trimite imediat; altfel rămâne ciornă până la „Trimite”.
- **Clientul** răspunde întrebare cu întrebare; fiecare răspuns se salvează separat. O
  întrebare apare doar cât timp condiția ei este îndeplinită; un răspuns care nu se mai
  aplică este șters. Fișierele sunt scanate antivirus; un fișier respins nu contează.
  „Transmite răspunsurile” verifică întrebările obligatorii afișate.
- **Revizuirea** (echipa de audit): fiecare răspuns este „Acceptat”, „Necesită
  clarificări” sau „Neverificabil” (ultimele două cer o notă). O clarificare poate
  deschide și o solicitare de clarificare. „Returnează” trimite chestionarul înapoi cu o
  notă; clientul vede doar răspunsurile de clarificat și notele lor. După ce toate
  răspunsurile sunt revizuite, „Marchează revizuirea ca finalizată”.
- **Important.** Răspunsurile sunt informații de la client. Nu stabilesc singure un
  statut de conformitate, un scor de risc sau verdictul. Pe pagina de conformitate,
  „Răspunsurile clientului pe controale” le arată lângă formularul de evaluare;
  statutul este întotdeauna decizia auditorului. Raportul de conformitate are secțiunea
  „Informații furnizate de client”.

### Registrul de riscuri

- **Metodologiile** (meniul „Metodologii de risc”; administratorii organizației și
  auditorii coordonatori ai furnizorului): o metodologie definește scala probabilității,
  scala impactului (3–5 niveluri, în română și engleză), matricea (nivelul fiecărei
  perechi probabilitate × impact: scăzut, mediu, ridicat, critic) și pragul de
  acceptare. O metodologie nouă pornește de la exemplul sintetic 5×5 al platformei;
  adaptați-l înainte de folosire. „Publică” îngheață versiunea.
- **Registrul** (fila „Riscuri” a auditului): alegeți o versiune publicată și creați
  registrul; un audit are un singur registru. Registrul rămâne intern până la
  „Partajează cu clientul”.
- **Riscurile** se adaugă manual (titlu, descriere, amenințare, vulnerabilitate,
  consecință, categorii de impact). Platforma nu creează niciun risc automat.
- **Evaluarea.** Alegeți probabilitatea și impactul; nivelul este citit din matrice și
  apare înainte de salvare. Fiecare evaluare (inerentă sau reziduală) se păstrează, cu
  justificarea ei. Riscul rezidual se evaluează după planificarea tratării.
- **Tratarea.** Pentru „Tratare planificată” sunt necesare tratarea (reducere,
  transfer, evitare, acceptare), un responsabil din organizația client, un termen și
  (în afară de acceptare) un plan.
- **Sursele.** Puteți asocia vulnerabilități și constatări confirmate, neconformități
  și răspunsuri revizuite ca dovezi, din lista de sugestii. O sursă nu schimbă nivelul,
  tratarea sau statusul riscului.
- **Clientul** vede riscurile evaluate ale registrului partajat. Oricine poate comenta;
  responsabilul riscului poate propune o tratare, raporta progresul și cere acceptarea
  riscului. Echipa de audit aplică sau refuză propunerile.
- **Acceptarea.** În limita pragului, acceptarea cerută de responsabil se înregistrează
  imediat. Peste prag, doar un evaluator independent al echipei (nu auditorul
  coordonator) o aprobă sau o respinge (respingerea cere o notă). Orice modificare a
  riscului retrage o acceptare în așteptare.
- **Raportul** „Registrul de riscuri” conține metodologia, hărțile riscurilor inerente
  și reziduale, riscurile și tratarea lor; raportul de conformitate are un rezumat al
  riscurilor.

### Riscurile organizației, de la un audit la altul (meniul „Riscuri”)

Pentru membrii organizației client.

- **Ce conține.** Când un audit se încheie, riscurile rămase deschise din registrul
  partajat intră în lista organizației, cu un număr propriu (`CRK-001`). Pentru auditurile
  încheiate mai demult, administratorul organizației folosește „Adaugă în listă”.
- **Între audituri.** Responsabilul unui risc consemnează progresul, propune un termen nou
  sau declară tratarea încheiată. Administratorul acceptă sau refuză termenul propus și
  poate schimba responsabilul, termenul și planul.
- **Nivelul** îl schimbă doar o echipă de audit. „Tratare declarată încheiată” înseamnă că
  organizația spune asta; un auditor nu a verificat încă.
- **Riscurile acceptate** expiră la data de revizuire. Primiți mesaje cu 30 și cu 7 zile
  înainte. O nouă acceptare se face doar într-un audit.
- **Următorul audit.** Administratorul bifează riscurile, alege auditul și apasă „Arată
  riscuri”. Le poate retrage până când echipa le preia. Firma de audit nu vede restul
  listei, iar numele altei firme de audit nu îi este arătat.
- **Nivelul în fiecare audit** apare pe pagina riscului, cu data și metodologia. Dacă două
  audituri au descris același risc, administratorul le poate marca drept același risc;
  marcajul se poate anula.
- **„Descarcă lista”** salvează lista ca fișier HTML.

Pentru echipa de audit: riscurile arătate de client apar în fila „Riscuri”, la „Din audituri
anterioare”. „Preia în acest audit” creează un risc neevaluat, pe care îl evaluați cu
metodologia auditului. Înainte de finalizare, pagina auditului arată ce riscuri rămân
deschise și ce nu ați preluat; lista informează, nu blochează.

### De remediat: problemele tehnice, de la un audit la altul (meniul „De remediat”)

Pentru membrii organizației client.

- **Ce conține.** Când un audit se încheie, constatările tehnice și vulnerabilitățile
  confirmate și neremediate intră în lista organizației, cu un număr propriu (`REM-001`).
  Pentru auditurile încheiate mai demult, administratorul organizației folosește „Adaugă în
  listă”. Aceeași problemă, găsită de două audituri, apare o singură dată.
- **Responsabil, plan și termen.** Le stabilește administratorul. Responsabilul consemnează
  progresul, propune un termen nou, încarcă fișiere și declară problema remediată.
- **„Declarată remediată, neverificată”** înseamnă că organizația spune asta. Doar o echipă
  de audit, cu dovezi, consemnează „remediere verificată”. Severitatea nu o puteți schimba.
- **Pentru vulnerabilități**, pagina din audit funcționează în continuare; ce scrieți acolo
  apare și în listă, și invers. Tot acolo se cere acceptarea temporară a unei vulnerabilități.
  Când acceptarea expiră, problema redevine deschisă.
- **Exploatată în practică.** Dacă o vulnerabilitate din listă intră pe lista celor exploatate
  (CISA KEV), administratorii și responsabilul primesc un mesaj. Prioritatea și termenul nu se
  schimbă singure.
- **Următorul audit.** Administratorul bifează problemele, alege auditul și apasă „Arată
  probleme”. Echipa vede planul, ce ați declarat și fișierele. O problemă poate fi retrasă
  până când echipa o verifică. Un audit care nu găsește din nou problema nu o închide.
- **„Descarcă lista”** salvează lista ca fișier HTML.

Pentru echipa de audit: problemele arătate de client apar în audit la „Audit tehnic” → „Din
audituri anterioare”. Pentru fiecare consemnați „Remediată” (cu dovezi ale acestui audit sau
un fișier al echipei), „Neremediată” sau „Nu s-a putut verifica”. După încheierea auditului,
aceeași pagină arată problemele rămase din el, pe care echipa le mai poate verifica. Înainte de
încheiere, pagina auditului arată ce rămâne neremediat; lista informează, nu blochează.
**După încheiere, constatările nu mai pot fi modificate.**

### Conformitatea: liste, evaluări și ce urmează

**Liste de controale** (meniul „Liste de controale”, pentru administratori)

- Importați o listă dintr-un fișier CSV sau JSON: un rând pentru fiecare control. „Verifică
  fișierul” arată ce se va importa și numește fiecare rând cu o eroare. Nimic nu se salvează
  până la „Importă lista”.
- Spuneți cine a scris lista, de unde provine și de ce o puteți folosi. Platforma nu verifică
  această declarație.
- Un administrator consemnează dacă lista a fost comparată cu sursa: verificată, neverificată
  sau respinsă. O listă respinsă nu mai poate fi aleasă în audituri noi.
- **Lista unui client** este folosită doar în auditurile cărora administratorul lui le-o oferă.
  Oferta poate fi retrasă până când auditul începe să folosească lista.

**Domeniul.** Un cadru fără listă poate rămâne în domeniu, dar un avertisment le spune
auditorului principal și clientului că nu poate fi evaluat. O spune și raportul.

**Paginile echipei** (audit, „Rapoarte”, „Conformitate”)

- O pagină pentru fiecare cadru arată progresul și filtrele. Mai multe controale care nu se
  aplică din același motiv pot fi marcate împreună.
- O pagină pentru fiecare control arată documentele și răspunsurile asociate, istoricul și
  formularul.
- „Conform” și „Parțial conform” cer cel puțin o sursă: o dovadă tehnică, un document
  acceptat, un răspuns revizuit sau un interviu ori o inspecție pe care le descrieți (cu cine,
  când, ce ați constatat). „Parțial conform” și „Neconform” cer o recomandare.
- Prima evaluare fixează lista pentru audit. O sursă care nu mai este valabilă este marcată;
  concluzia rămâne până evaluați din nou.
- Înainte de încheiere, pagina auditului arată ce nu a fost evaluat, ce nu are sursă și ce
  neconformități vor ajunge la client. Auditul poate fi încheiat și așa.

**După audit.** Neconformitățile intră în lista „De remediat” a clientului după ce auditul este
încheiat **și** raportul de conformitate este publicat. Clientul planifică, lucrează și declară,
la fel ca pentru celelalte probleme. Într-un audit următor, pagina controlului arată ce a arătat
clientul; după o evaluare nouă, echipa o poate consemna ca verificare. O evaluare nu închide
nimic singură.

**Pagina „Conformitate” a clientului** arată concluzia publicată a fiecărui control, audit cu
audit. Versiunile diferite ale unui cadru apar separat. Nu există un scor și nu este o
certificare.

### Biblioteca de documente

- **Biblioteca** (meniul „Documente”; administratorii și utilizatorii clientului):
  păstrați o singură dată politicile, procedurile, planurile, certificatele, contractele,
  rapoartele și înregistrările și refolosiți-le în audituri. Fiecare document are o
  referință (`DOC-001`), un tip, o clasificare, un responsabil, etichete și, opțional,
  date de revizuire și de expirare.
- **Versiuni.** Încărcați un fișier pentru a adăuga o versiune; este scanat antivirus
  înainte de a putea fi folosit. Versiunile nu pot fi modificate sau șterse. Activați
  documentul după ce are o versiune curată. Un document nu se șterge niciodată: îl
  arhivați (și îl puteți restaura).
- **Documentele restricționate** sunt vizibile doar administratorilor, responsabilului și
  celui care le-a creat. Partajarea unuia necesită aprobarea unui al doilea administrator
  (nu cel care a cerut-o). La auditor, doar auditorul coordonator și evaluatorii îl pot
  descărca, iar fiecare descărcare este înregistrată.
- **Partajarea cu un audit.** Responsabilul sau un administrator alege un audit deschis
  și o versiune. Auditorul vede exact acea versiune, chiar dacă încărcați ulterior una
  nouă. Cât timp auditul este deschis, puteți revoca partajarea (cu o notă); auditorul
  vede apoi doar că a fost revocată.
- **Alegeți din bibliotecă.** Când răspundeți la o solicitare sau la o întrebare cu
  fișier, „Alegeți din bibliotecă” folosește o versiune din bibliotecă în loc de o nouă
  încărcare: versiunea este partajată cu auditul, copiată și scanată din nou. Un document
  restricționat trebuie mai întâi partajat și aprobat.
- **Auditorul** (fila „Documente” a auditului) revizuiește o versiune partajată
  (acceptat, depășit sau insuficient, cu o notă pentru client și o notă internă) și o
  leagă de un control de conformitate, o constatare, o vulnerabilitate sau un risc. Un
  document nu stabilește niciodată un statut de conformitate, un nivel de risc sau
  verdictul.
- **Mementouri.** Responsabilul este anunțat cu două săptămâni înainte de datele de
  revizuire și de expirare; auditorul coordonator este anunțat când un document partajat
  a expirat. Panoul arată documentele de revizuit, cele care expiră și partajările care
  așteaptă aprobarea dumneavoastră.
- **Rapoarte.** Rapoartele de conformitate și registrul de riscuri enumeră documentele
  clientului pe care s-a bazat auditul (referință, versiune, SHA-256, rezultatul
  revizuirii); fișierele nu sunt incluse.

### Contestarea unei constatări

- **Când.** Dacă nu sunteți de acord cu o constatare sau o vulnerabilitate confirmată,
  apăsați „Contestă” în dreptul ei. Administratorii clientului pot contesta orice
  element; responsabilul unei remedieri poate contesta acea vulnerabilitate. După
  aprobarea raportului nu se mai poate contesta nimic.
- **Ce scrieți.** Alegeți un motiv, explicați-l (cel puțin 20 de caractere; textul nu mai
  poate fi modificat) și, dacă doriți, propuneți un rezultat. Apoi adăugați dovezi:
  fișiere sau versiuni din biblioteca de documente.
- **Ce urmează.** Deocamdată nu se schimbă nimic, iar remedierea continuă. Echipa de
  audit răspunde în 10 zile și poate cere o singură dată dovezi suplimentare. Apoi un
  revizor independent decide în 5 zile. Auditorul coordonator poate prelungi fiecare
  termen o singură dată, cu un motiv.
- **Decizia.** Admisă sau admisă parțial: elementul este respins, i se reduce severitatea
  sau prioritatea de remediere ori se solicită o excepție pentru controlul dumneavoastră
  compensator (pe care o aprobă tot partea dumneavoastră). Respinsă: elementul rămâne
  cum era. Decizia este finală. Puteți retrage contestația până la decizie.
- **Auditorul** (fila „Contestații” a auditului) vede contestațiile deschise și
  termenele lor. Răspund auditorul coordonator, auditorii și specialiștii în
  conformitate. Decide un revizor din echipă, dar nu cel care a confirmat elementul sau
  a scris răspunsul.
- **Rapoarte.** Un raport nu poate fi aprobat cât timp există o contestație deschisă.
  După o decizie, generați o versiune nouă. Raportul tehnic enumeră contestațiile.

### Păstrarea datelor (meniul „Păstrarea datelor”)

Pagina este pentru administratorii furnizorului și pentru administratorul clientului.

- **Politica.** Un administrator al furnizorului scrie cât se păstrează fiecare fel de
  fișier, iar **alt administrator** o aprobă. Perioada începe la închiderea auditului.
  Valorile propuse sunt exemple, nu consultanță juridică. Fără o politică aprobată nu se
  șterge nimic pe baza ei. Platforma are și o limită proprie, afișată pe pagină: niciun
  fișier nu se șterge mai devreme de ea.
- **Blocarea ștergerii.** Pentru un litigiu sau o anchetă, orice administrator al
  furnizorului poate bloca ștergerea pentru un audit sau pentru un client întreg. Se aplică
  imediat. Ridicarea cere doi administratori: unul o solicită, altul o aprobă.
- **Lista de ștergere.** Se întocmește lunar sau la cerere, cu fișierele a căror perioadă
  s-a încheiat.
  1. Un administrator o verifică și poate exclude fișiere, cu un motiv.
  2. O trimite spre aprobare.
  3. Alt administrator o aprobă sau o respinge. **După aprobare, ștergerea este
     definitivă.**
- **După ștergere** rămân numele, dimensiunea, datele și amprenta SHA-256, iar în locul
  descărcării apare „Conținut șters la…”. Procesul-verbal se descarcă din pagina listei.
  Copiile de siguranță mai vechi pot conține fișierul până expiră.
- **Nu se șterg niciodată** rapoartele, istoricul și jurnalul de audit.
- **Clientul** vede perioadele, fișierele a căror perioadă se încheie în 90 de zile,
  blocările (fără motiv) și ce s-a șters. Descărcați din timp ce vreți să păstrați.

### Copia datelor (meniul „Datele noastre”)

Pagina este pentru administratorii organizației client. Firma de audit și administratorul
platformei nu pot cere și nu pot deschide copia.

- **Cererea.** Alegeți limba, introduceți parola contului și un cod nou din aplicația de
  autentificare. Dacă vă autentificați doar cu contul companiei, se cere numai codul. În locul
  codului puteți folosi un passkey sau o cheie. Codurile de recuperare nu sunt acceptate. Ceilalți administratori sunt anunțați.
- **Pregătirea** are loc în fundal. Puteți închide pagina; primiți o notificare la final.
- **Conținutul.** Tot ce vede organizația în platformă, cu fișierele în forma lor originală. Nu
  conține parole, coduri sau chei. Fișierele care nu au putut fi incluse sunt numite, cu
  motivul.
- **Folosirea.** Dezarhivați toate părțile în același dosar și deschideți `index.html`; nu este
  nevoie de internet. Aceleași date sunt și în tabele CSV și în fișiere JSON. Secțiunea „Cum se
  verifică” din `index.html` arată cum confirmați că fișierele sunt întregi.
- **Durata.** Copia poate fi descărcată 7 zile, apoi se șterge definitiv. O puteți șterge și mai
  devreme. O copie nouă o înlocuiește pe cea veche. Fiecare descărcare apare la „Pașii acestei
  copii”.
- **Arhiva nu are parolă.** După descărcare, protejarea ei este în grija dumneavoastră.

Dacă administratorul platformei anunță o dată de încheiere a accesului, primiți o notificare,
iar data apare pe această pagină. După dezactivarea organizației, copia nu mai poate fi cerută
sau descărcată.

### Încheierea relației cu un client (administratorul platformei)

În „Administrare”, sub numele clientului, „Încheierea relației” arată ce mai este de făcut: data
anunțată, copia datelor, auditurile, autorizațiile, agenții, testele și legăturile. Lista nu
șterge și nu blochează nimic. La data anunțată nu se întâmplă nimic automat: organizația se
dezactivează de pe aceeași pagină, după ce vedeți ce este afectat.

### Cineva pleacă din organizație („Membri”)

„Încheie accesul…” de lângă o persoană arată ce este deschis pe numele ei: sarcini, solicitări,
chestionare, riscuri, probleme de remediat, documente, întâlniri, locuri în echipe de audit.

1. Alegeți cine preia: o persoană pentru toate, câte una pentru fiecare fel sau nimeni.
2. Apăsați „Încheie accesul”. Accesul se încheie imediat. Pagina arată ce a preluat fiecare.
3. Regulile obișnuite rămân, deci ceva poate rămâne fără responsabil. Persoanele responsabile sunt
   anunțate și aleg pe cineva. Ce rămâne pe numele persoanei este la „Lucrări deschise…”.

Istoricele păstrează cine ce a făcut. Singurul administrator al unei organizații nu poate fi scos; în
caz de urgență o poate face un administrator de platformă, cu un motiv.

„Retrage invitația…” anulează o invitație neacceptată. Contul se șterge complet dacă persoana nu a
mai fost invitată în altă parte și nu este numită nicăieri.

### Securitatea contului (meniul „Setări”)

Un singur loc pentru tot ce ține de contul dumneavoastră.

- **Adresa de email.** „Schimbă adresa…”: scrieți adresa nouă și confirmați cu parola și un cod.
  Primiți un link la adresa nouă, valabil 24 de ore. Până nu îl deschideți și nu apăsați „Confirmă
  adresa”, nu se schimbă nimic. După aceea vă autentificați din nou, cu adresa nouă și aceeași parolă.
  Adresa veche nu trebuie să mai funcționeze.
- **Ați primit un anunț despre o schimbare pe care nu ați cerut-o?** Deschideți linkul din mesaj și
  apăsați „Oprește schimbarea”. Se închid toate sesiunile. Și o parolă nouă oprește o schimbare care
  așteaptă. Alegeți apoi o parolă nouă, pentru că cineva
  o cunoaște pe cea veche.
- **Coduri de recuperare.** Vedeți câte au mai rămas și puteți crea altele; cele vechi nu mai
  funcționează. Sunt afișate o singură dată. Când se folosește unul, primiți un e-mail.
- **Aplicația de autentificare.** Pentru a o înlocui aveți nevoie de parolă și de un cod din cea veche
  sau de o cheie. Ați pierdut telefonul? Intrați cu un cod de recuperare; timp de 15 minute nu se mai
  cere cod.
- **Prea multe răspunsuri greșite.** După cinci parole sau coduri greșite în aceeași sesiune, ea se
  închide și primiți un e-mail. Contul nu este blocat; autentificați-vă din nou.
- **Ce s-a întâmplat cu contul.** Autentificări, încercări nereușite și schimbări, cu data și
  dispozitivul.
- **Numele.** Îl puteți schimba oricând. Administratorii organizației sunt anunțați, iar jurnalul
  păstrează numele de la momentul fiecărui eveniment.

### Passkey-uri și chei de securitate (meniul „Setări”)

O pagină falsă poate afla parola și codul, dar nu poate folosi o cheie. Cheia este în telefon, în
calculator, într-un manager de parole (passkey) sau este un dispozitiv USB. Nimeni nu este obligat să
adauge una.

1. „Adaugă o cheie…”: dați-i un nume, confirmați cu parola și un cod, apoi urmați fereastra browserului.
2. Adăugați încă una, pe alt dispozitiv. Dacă o pierdeți pe prima, o aveți pe a doua.

- **La autentificare:** „Intră cu un passkey” (fără parolă, pentru cheile cu semnul „Intră fără
  parolă”) sau, după parolă, „Folosește un passkey sau o cheie”.
- **La confirmări** (copia datelor, adresa nouă…): „Confirmă cu o cheie”, în locul codului.
- **„Sincronizată”** înseamnă că Apple, Google sau managerul de parole o copiază pe celelalte dispozitive
  ale dumneavoastră. Este la fel de sigură ca acel cont.
- **„Oprește codurile…”** se poate cu cel puțin două chei. De atunci intrați doar cu o cheie sau cu un
  cod de recuperare, iar o pagină falsă nu are ce cod să ceară. Păstrați codurile de recuperare la loc
  sigur și nu le scrieți pe o pagină la care ați ajuns dintr-un mesaj.
- **Ați pierdut o cheie?** Ștergeți-o din listă; celelalte sesiuni se închid. Le-ați pierdut pe toate?
  Intrați cu parola și un cod de recuperare, apoi adăugați alta sau reporniți codurile.
- Dacă adresa platformei se schimbă, cheile trebuie adăugate din nou.

### Administratorii platformei (Administrare, „Administratori”)

1. Un administrator apasă „Propune un administrator…” și scrie motivul. Adresa nu trebuie să aibă acces
   la nicio organizație.
2. **Alt** administrator apasă „Aprobă…”. Dacă nu există un cont, persoana primește o invitație.
3. Persoana acceptă din Setări, cu parola și aplicația de autentificare. Abia atunci are dreptul.

Fiecare pas așteaptă cel mult 7 zile. „Retrage rolul…” și „Renunță la rol…” lasă contul, fără drepturi
de administrare. Ultimul administrator activ nu poate fi scos. Toți administratorii sunt anunțați la
fiecare schimbare. Dacă sunteți singurul administrator, al doilea se creează de pe server
(`docs/OPERATIONS.md` §41). Platforma poate cere administratorilor un passkey sau o cheie; până
intrați cu una, se deschid doar setările.

### Fișiere stocate (Administrare, „Fișiere stocate”)

Aici vedeți dacă fișierele platformei sunt încă întregi și cu ce chei sunt criptate. Sunt doar numere,
fără nume de fișiere sau de clienți. În fiecare noapte, o parte din fișiere este citită și comparată cu
amprenta ei, astfel încât fiecare să fie verificat cel puțin o dată la 30 de zile (setare).

Un mesaj roșu înseamnă că unele fișiere lipsesc, sunt deteriorate sau au nevoie de o cheie pe care
aplicația nu o are. Nimic nu se repară automat: cine administrează serverul urmează
`docs/OPERATIONS.md` §43.4. Sunteți anunțat o singură dată, când apare o problemă nouă. Organizația își
vede fișierele în jurnalul ei de securitate. Cheia se schimbă doar pe server.

### Datele mele (Setări, „Datele mele”)

Pentru orice utilizator autentificat cu parola proprie:

- **Unde apar:** fiecare loc, de câte ori și dacă s-ar șterge, s-ar înlocui sau ar rămâne în cazul
  unei eliminări.
- **Copia datelor mele:** o arhivă cu profilul, organizațiile, sesiunile și acțiunile dumneavoastră.
  Cere parola și un cod nou. Nu conține texte din audituri.
- **Eliminarea de pe platformă:** scrieți motivul, fără nume sau adresă. Doi administratori de
  platformă verifică cererea. După aprobare trec 14 zile; până atunci o puteți opri din aceeași
  pagină. Primiți un e-mail la fiecare pas.

**Nu este o ștergere completă.** Rapoartele publicate, semnăturile, autorizările semnate, istoricele,
jurnalul de audit, textele, fișierele și copiile de rezervă păstrează ce este scris în ele.

### Cererile de eliminare și persoanele fără cont

**Administratorul unei organizații:** în „Membri”, „Eliminare de pe platformă…” face cererea pentru un
membru sau un fost membru. Pentru cineva care doar pleacă ajunge încheierea accesului. „Persoane fără
cont” caută un nume sau o adresă în câmpurile făcute pentru o persoană și spune unde se poate
schimba.

**Administratorul platformei:** Administrare, „Datele persoanelor”.

1. Cererea arată ce o împiedică: acces, lucrări deschise, o păstrare obligatorie a datelor, ultimul
   administrator al platformei. Rezolvați-le mai întâi.
2. Un administrator apasă „Pregătește”, **altul** „Aprobă eliminarea”. Fiecare confirmă cu parola și
   un cod nou. Nimeni nu decide despre sine.
3. După perioada de așteptare eliminarea se face. În locul numelui apare „Former user” și un cod. Nu
   se poate anula.

### Jurnalul de securitate (meniul „Jurnal de securitate”)

Pagina este pentru administratorii organizației și, la firma de audit, și pentru auditorii
principali. Arată cine ce a făcut, când și cu ce rezultat.

- **Clientul** vede ce au făcut oamenii lui și ce au făcut firma de audit și administratorii
  platformei cu datele lui, de exemplu cine a descărcat un document. Munca internă a echipei de
  audit nu apare. Pagina spune de la ce dată este completă lista.
- **Căutarea** se face după perioadă, persoană, fel, audit și rezultat. „Detalii” arată datele
  tehnice ale unui eveniment.
- **Jurnalul ca fișier.** „Pregătește un fișier”: alegeți perioada (cel mult 366 de zile) și
  formatul, apoi confirmați cu parola și un cod nou. Notați suma SHA-256 afișată la final și
  păstrați-o separat: cu ea se verifică fișierul. Descărcarea apare și ea în jurnal.
- **Notificări.** Administratorii sunt anunțați despre un administrator nou, o aplicație de
  autentificare resetată, un cont blocat și multe fișiere descărcate de o persoană într-un timp
  scurt. Mesajul spune ce s-a întâmplat, nu că este un atac. Dacă nu vă așteptați la asta,
  întrebați persoana sau încheiați-i accesul din „Membri”.

Administratorul platformei are aceeași pagină în „Administrare”, „Istoric”, doar pentru faptele
administrative.

## Semnarea și publicarea unui raport

**O singură dată (administratorul firmei de audit).** În **Semnarea rapoartelor**, înregistrați numărul din certificatul
calificat al fiecărui auditor care semnează (câmpul „serialNumber”, de exemplu `PNORO-…`). Certificatul unui
administrator îl înregistrează alt administrator. Tot aici stabiliți cine are voie să semneze.

**La fiecare raport:**

1. După aprobare, apăsați **Solicită semnătura** și confirmați identitatea.
2. Descărcați PDF-ul aprobat și semnați-l pe calculatorul dumneavoastră, în aplicația furnizorului de certificat
   sau în Adobe Acrobat Reader: format PAdES, **cu marcă temporală**. Nu îl modificați și nu îl imprimați din nou.
3. Încărcați fișierul semnat. Verificarea durează câteva minute.
4. Apăsați **Publică pentru client**.

Dacă fișierul este refuzat, pagina spune de ce: nu este raportul aprobat, are alte modificări, semnătura vizibilă
acoperă text, certificatul nu este calificat sau nu este al dumneavoastră, lipsește marca temporală. Puteți renunța
la cerere („Anulează cererea de semnare”) și începe din nou.

**„Descarcă raportul semnat (PDF)”** dă fișierul cu semnătura în el. Pe acesta îl păstrează clientul: semnătura se
verifică în orice cititor PDF. Certificatul și codul PIN nu ajung niciodată la platformă.

## Autentificarea cu contul companiei (SSO)

### Pentru toți utilizatorii

- Pe pagina de autentificare introduceți adresa de e-mail de serviciu și apăsați **„Intră cu
  contul companiei”**. După furnizorul companiei urmează codul din aplicația de
  autentificare a platformei, de fiecare dată.
- **Aveți deja cont?** Prima dată vă autentificați și cu parola, apoi confirmați legătura
  („Leagă contul”). O singură dată.
- **Aveți o invitație în așteptare?** Intrați direct cu contul companiei; nu vă trebuie parolă.
- Sesiunea deschisă astfel include **doar organizația respectivă**. Pentru celelalte
  organizații intrați cu parola.
- În **Setări → Sesiunile mele** vedeți unde sunteți autentificat și puteți închide
  celelalte sesiuni. Tot acolo puteți scoate legătura cu un cont al companiei.

### Pentru administratori (meniul „Autentificare unică (SSO)”)

1. **Dovediți domeniul** de e-mail: generați tokenul, publicați înregistrarea DNS TXT, apoi
   apăsați „Verifică acum”. Domeniile publice (gmail.com etc.) nu sunt acceptate.
2. **La furnizorul de identitate** creați o aplicație web OpenID Connect cu adresa de
   întoarcere afișată pe pagină:
   - *Microsoft Entra ID:* App registrations → New registration, platforma „Web”; secretul
     din Certificates & secrets; adăugați câmpul opțional `email` în ID token. Emitentul:
     `https://login.microsoftonline.com/<ID-ul directorului>/v2.0`.
   - *Google Workspace:* Google Cloud → OAuth client ID, „Web application”. Emitentul:
     `https://accounts.google.com`.
   - *Okta:* Applications → Create App Integration → OIDC, „Web Application”. Emitentul este
     adresa organizației Okta.
   - *Keycloak:* client OpenID Connect cu „Client authentication”. Emitentul:
     `https://<server>/realms/<realm>`.

   Doar Keycloak a fost verificat de noi. Pentru ceilalți, testul de la pasul 4 arată dacă
   setările sunt bune.
3. **Scrieți conexiunea:** emitentul, identificatorul, secretul și domeniile. Secretul nu mai
   este afișat niciodată.
4. **Testați** cu un cont al companiei. Dacă testul nu reușește, pagina spune motivul.
5. **Alt administrator aprobă.** Cu un singur administrator conexiunea nu poate fi pusă în uz.

- **SSO obligatoriu** se bifează în conexiune și se aplică după aprobare. Membrii nu mai
  deschid organizația cu parola. Administratorii o pot face, ca soluție de rezervă;
  ceilalți administratori sunt anunțați.
- **Dezactivarea** o face un singur administrator, are efect imediat și închide sesiunile
  deschise prin conexiune.
- Platforma nu creează conturi și nu preia roluri de la furnizor: invitați oamenii ca până
  acum. **Când cineva pleacă**, încheiați-i accesul și din „Membri”.
- Invitați oamenii cu puțin timp înainte să înceapă lucrul: cine administrează furnizorul
  companiei ar putea completa o invitație încă nefolosită.

## Remedierea (pagina unei vulnerabilități)

Cardul „Ciclul de remediere” arată etapa curentă:

| Etapă | Cine o atinge |
|---|---|
| Deschisă | cerută de auditor |
| Planificată | clientul descrie măsura și termenul |
| În lucru | clientul raportează progresul |
| Implementată | clientul declară remedierea |
| Necesită retestare | cerută de auditor |
| Verificată | doar după retestarea auditorului, cu dovadă |
| Risc acceptat | prin aprobarea cu patru ochi; constatarea se păstrează |
| Redeschisă | retestare eșuată sau acceptare revocată |

Clientul nu poate declara singur o vulnerabilitate ca remediată.

## Notificări

- **În aplicație** (clopoțelul):
  - sarcini atribuite, termene apropiate;
  - documente solicitate sau primite, dovezi respinse;
  - constatări confirmate, remedieri depășite, retestări necesare;
  - rapoarte disponibile, aprobări necesare;
  - mesaje noi;
  - întâlniri programate sau anulate;
  - pentru administratori: conturi și descărcări (vezi „Jurnalul de securitate”).
- **Preferințe** pentru fiecare tip: în aplicație și e-mail.
- **E-mail.** Dacă nu este configurat un server de e-mail, notificările se livrează
  doar în aplicație, iar platforma arată livrarea e-mail ca indisponibilă.

## Panoul operațional (meniul „Panou operațional”)

Fiecare utilizator vede doar panourile rolului său, calculate de server:
- **Administrarea platformei:** audituri active sau blocate, clienți, auditori,
  încărcarea echipei, notificări și joburi eșuate, riscuri operaționale;
- **Auditor principal:** audituri alocate, progres, sarcini, termene, răspunsuri
  client de analizat, constatări de revizuit;
- **Revizor:** rapoarte în așteptarea aprobării, decizii, constatări care necesită
  revizuire;
- **Client:** progres, solicitări deschise, documente lipsă, remedieri, rapoarte
  publicate.

## Limitări cunoscute

- Adresa de e-mail o poate schimba doar persoana, nu și un administrator. Două conturi ale aceleiași persoane nu pot fi unite.
- Jurnalul nu se trimite singur către un sistem de monitorizare, nu înregistrează fiecare pagină deschisă, iar evenimentele nu se șterg niciodată.
- Eliminarea unei persoane nu este o ștergere completă: rapoartele, jurnalul, textele și fișierele
  păstrează numele acolo unde este scris.
- Copia datelor este numai pentru organizația client; firma de audit nu are una. O copie nu poate fi importată înapoi în platformă. Un raport publicat este inclus și cu semnătura în el (fișierul care se termină în `-signed.pdf`).
- Nu există calendar extern și nici notificări push.
- Șabloanele de chestionare nu pot fi importate sau exportate; răspunsurile nu sunt punctate.
- Organizația client nu poate adăuga singură probleme de remediat, fără un audit, și nu poate porni scanări. O problemă se închide doar când o echipă de audit verifică remedierea.
- Platforma nu are liste de controale pentru DORA, PCI DSS și SOC 2, iar pentru standardele ISO are doar identificatorii. Organizația își importă propria listă și răspunde de dreptul de a o folosi.
- Lista de controale a unui audit nu poate fi schimbată după prima evaluare. Chestionarele și riscurile pot fi legate doar de controale din listele platformei.
- Nu există scor de conformitate, certificat sau declarație de aplicabilitate, iar o concluzie de conformitate nu poate fi contestată în platformă.
- Aceeași problemă este recunoscută doar dacă este identică (același activ și aceeași regulă, sau același activ, produs și CVE). Un server înregistrat ca două active dă două intrări.
- Organizația client nu poate adăuga singură riscuri, fără un audit; analiza cantitativă a riscurilor (pierderi monetare) nu există.
