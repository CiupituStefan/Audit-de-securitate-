# Demonstrația gratuită

*(Free demonstration in GitHub Codespaces, in Romanian. Files: `.devcontainer/`.)*

Platforma întreagă, pornită într-un calculator temporar al GitHub, fără card și fără server propriu.
**Numai pentru probe și prezentări, cu date inventate.** Nu este instalarea pentru clienți; aceea este în
[LAUNCH.md](LAUNCH.md).

## Pornire

1. Pe pagina proiectului din GitHub: **Code → Codespaces → Create codespace**.
2. Așteptați. Prima pornire construiește programele și durează mai multe minute.
3. În terminal apar adresa, conturile și parola. Sunt create la prima pornire, diferite de fiecare dată, și
   rămân în fișierul `~/cyberaudit-demo.txt`.
4. La prima intrare în cont, unde se cere, scanați codul cu o aplicație de autentificare de pe telefon.

E-mailurile trimise de platformă nu pleacă nicăieri: se citesc la a doua adresă din listă.

## Cine poate intra

Adresa este privată: o deschide doar contul GitHub care a creat demonstrația. Pentru o prezentare, în fila
**Ports**, clic dreapta pe portul 3000 → **Port Visibility → Public**, apoi înapoi pe **Private**. Portul 8025
rămâne privat: acolo sunt linkurile de resetare a parolelor.

## Limite

- GitHub oferă un număr de ore gratuite pe lună; fără card, la terminarea lor demonstrația doar se oprește.
- Alegeți mașina cu 2 procesoare (este de ajuns: platforma folosește aproximativ 2 GB de memorie). Cu 4 procesoare
  orele gratuite se consumă de două ori mai repede.
- Se oprește singură când nu este folosită. Datele rămân; la redeschidere pornește din nou.
- GitHub șterge un codespace nefolosit mult timp, cu tot cu datele lui.
- Scanările tehnice, semnarea calificată și copiile de siguranță nu sunt pornite aici.
- Antivirusul își descarcă semnăturile la prima pornire; până atunci fișierele încărcate așteaptă.

Pornirea, autentificarea prin adresa publică și repornirea sunt verificate în CI
(`.devcontainer/test.sh`). Trecerea prin adresa reală a GitHub nu poate fi verificată acolo.
