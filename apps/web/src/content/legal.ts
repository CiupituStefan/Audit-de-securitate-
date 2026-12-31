// The public texts: privacy, terms of use, cookies. They describe what the application really
// does. They are a proposal: until the operator notes the day a lawyer approved them
// (OPERATOR_TEXTS_APPROVED_ON), every page says that they are a draft.
import type { Operator } from "@/lib/operator";

export type LegalPage = "privacy" | "terms" | "cookies";
export interface LegalSection {
  title: string;
  text?: string[];
  list?: string[];
}
export interface LegalText {
  title: string;
  intro: string;
  sections: LegalSection[];
}

const MISSING = { ro: "[necompletat de operator]", en: "[not filled in by the operator]" };

function ro(o: Operator): Record<LegalPage, LegalText> {
  const or = (v: string) => v || MISSING.ro;
  return {
    privacy: {
      title: "Confidențialitatea datelor",
      intro: `Ce date personale folosește platforma CYBERAUDIT PRO, de ce și ce drepturi aveți. Platforma este administrată de ${or(o.name)} (${or(o.registration)}), cu sediul în ${or(o.address)}.`,
      sections: [
        {
          title: "Cine răspunde de date",
          text: [
            "Pentru conturile de utilizator și securitatea platformei, operatorul de date este administratorul platformei, numit mai sus.",
            "Pentru datele dintr-un audit (documente, răspunsuri, dovezi, constatări), decid organizația auditată și firma de audit. Administratorul platformei le păstrează și le prelucrează în numele lor, conform contractului.",
          ],
        },
        {
          title: "Ce date folosim",
          list: [
            "datele contului: nume, adresă de e-mail, limba aleasă, rolul în organizație;",
            "datele de autentificare: parola (păstrată doar ca amprentă care nu poate fi citită), datele celui de-al doilea factor, cheile de acces;",
            "jurnalul de securitate: cine ce a făcut, când, de la ce adresă IP și cu ce browser;",
            "datele introduse în audituri de organizații și de auditori, care pot numi persoane.",
          ],
        },
        {
          title: "De ce le folosim",
          list: [
            "pentru a oferi platforma, conform contractului;",
            "pentru securitate: a recunoaște și a opri accesul nepermis (interes legitim);",
            "pentru obligațiile legale ale celor implicați.",
          ],
          text: ["Nu folosim datele pentru reclame, nu le vindem și nu facem profiluri. Nicio decizie despre o persoană nu este luată automat."],
        },
        {
          title: "Unde sunt păstrate și cine le vede",
          text: [
            `Datele sunt găzduite în: ${or(o.dataLocation)}.`,
            "Fișierele încărcate sunt criptate de aplicație înainte de a fi salvate. Fiecare organizație vede doar datele ei și auditurile la care participă.",
            "Le mai pot vedea furnizorii care găzduiesc platforma și trimit e-mailurile, în limita contractelor cu ei, și autoritățile, când legea o cere.",
          ],
        },
        {
          title: "Cât timp",
          text: [
            "Datele contului se păstrează cât timp contul este folosit. Dosarul unui audit se păstrează cât au stabilit părțile și cât cere legea, apoi se șterge după aprobarea a doi administratori.",
            "Jurnalul de securitate și rapoartele semnate nu pot fi modificate. La cerere, datele persoanei sunt înlăturate din locurile unde legea permite.",
          ],
        },
        {
          title: "Drepturile dumneavoastră",
          text: [
            "Puteți cere acces la date, corectarea, ștergerea, restricționarea sau transferul lor și vă puteți opune prelucrării. Datele proprii se pot descărca direct din Setări, pagina „Datele mele”.",
            `Scrieți la ${or(o.privacyEmail)}. Dacă nu sunteți mulțumit de răspuns, vă puteți adresa Autorității Naționale de Supraveghere a Prelucrării Datelor cu Caracter Personal (www.dataprotection.ro).`,
          ],
        },
      ],
    },
    terms: {
      title: "Termeni de utilizare",
      intro: `Regulile după care se folosește platforma CYBERAUDIT PRO, administrată de ${or(o.name)}. Contractul semnat cu organizația dumneavoastră are prioritate față de acest text.`,
      sections: [
        {
          title: "Conturi",
          list: [
            "Contul se primește prin invitație și este personal. Nu se împrumută.",
            "Al doilea factor de autentificare este obligatoriu.",
            "Anunțați imediat dacă bănuiți că altcineva v-a folosit contul.",
          ],
        },
        {
          title: "Teste tehnice doar cu autorizare",
          text: [
            "Verificările tehnice se fac numai asupra sistemelor pentru care organizația care le deține a dat o autorizare scrisă, în perimetrul și în intervalul din autorizare.",
            "Este interzisă folosirea platformei împotriva unor sisteme fără această autorizare. Accesul fără drept la un sistem informatic este infracțiune.",
          ],
        },
        {
          title: "Ce nu este permis",
          list: [
            "încărcarea de fișiere dăunătoare sau de date pe care nu aveți dreptul să le folosiți;",
            "ocolirea măsurilor de securitate sau încercarea de a vedea datele altei organizații;",
            "folosirea platformei în alt scop decât auditul de securitate.",
          ],
        },
        {
          title: "Rezultatele auditului",
          text: [
            "Un raport descrie situația constatată la data lui, în perimetrul convenit. Nu garantează că un sistem nu are și alte vulnerabilități și nu este o certificare, dacă nu se spune altfel.",
            "Concluziile aparțin auditorului care semnează raportul.",
          ],
        },
        {
          title: "Confidențialitate și disponibilitate",
          text: [
            "Datele unui audit sunt confidențiale și se folosesc doar pentru acel audit.",
            "Nivelul de disponibilitate, asistența și limitele răspunderii sunt cele din contract.",
          ],
        },
        {
          title: "Legea aplicabilă și contact",
          text: ["Se aplică legea română.", `Întrebări: ${or(o.email)}.`],
        },
      ],
    },
    cookies: {
      title: "Cookie-uri",
      intro: "Platforma folosește doar cookie-uri necesare funcționării. Nu folosește cookie-uri de reclamă, de statistică sau ale altor companii, de aceea nu vă cere acordul.",
      sections: [
        {
          title: "Ce cookie-uri sunt folosite",
          list: [
            "ca_session: vă ține autentificat; dispare la deconectare sau la expirarea sesiunii;",
            "ca_csrf: oprește alte site-uri să trimită cereri în numele dumneavoastră; aceeași durată;",
            "ca_sso și ca_sso_link: doar în timpul autentificării prin compania dumneavoastră, câteva minute;",
            "NEXT_LOCALE: ține minte limba aleasă, un an.",
          ],
        },
        {
          title: "Cum le puteți șterge",
          text: ["Din setările browserului. Fără primele două nu vă puteți autentifica; paginile publice funcționează și fără cookie-uri."],
        },
      ],
    },
  };
}

function en(o: Operator): Record<LegalPage, LegalText> {
  const or = (v: string) => v || MISSING.en;
  return {
    privacy: {
      title: "Privacy",
      intro: `Which personal data the CYBERAUDIT PRO platform uses, why, and what rights you have. The platform is run by ${or(o.name)} (${or(o.registration)}), with its office at ${or(o.address)}.`,
      sections: [
        {
          title: "Who is responsible for the data",
          text: [
            "For user accounts and the security of the platform, the controller is the operator of the platform, named above.",
            "For the data of an audit (documents, answers, evidence, findings), the audited organisation and the audit firm decide. The operator of the platform stores and processes them on their behalf, under the contract.",
          ],
        },
        {
          title: "Which data we use",
          list: [
            "account data: name, e-mail address, chosen language, role in the organisation;",
            "sign-in data: the password (kept only as a fingerprint that cannot be read), the data of the second factor, the access keys;",
            "the security log: who did what, when, from which IP address and with which browser;",
            "the data that organisations and auditors enter in audits, which may name people.",
          ],
        },
        {
          title: "Why we use them",
          list: [
            "to provide the platform, under the contract;",
            "for security: to recognise and stop access that is not allowed (legitimate interest);",
            "for the legal obligations of those involved.",
          ],
          text: ["We do not use the data for advertising, we do not sell them and we do not build profiles. No decision about a person is taken automatically."],
        },
        {
          title: "Where they are kept and who sees them",
          text: [
            `The data are hosted in: ${or(o.dataLocation)}.`,
            "Uploaded files are encrypted by the application before they are stored. Each organisation sees only its own data and the audits it takes part in.",
            "They may also be seen by the suppliers that host the platform and send its e-mails, within the limits of their contracts, and by the authorities, when the law requires it.",
          ],
        },
        {
          title: "For how long",
          text: [
            "Account data are kept while the account is used. The file of an audit is kept for as long as the parties agreed and the law requires, and is then deleted after two administrators approve.",
            "The security log and signed reports cannot be changed. On request, a person's data are removed from the places where the law allows it.",
          ],
        },
        {
          title: "Your rights",
          text: [
            "You can ask for access to your data, for their correction, deletion, restriction or transfer, and you can object to their use. Your own data can be downloaded directly from Settings, page “My data”.",
            `Write to ${or(o.privacyEmail)}. If you are not satisfied with the answer, you can contact the Romanian data protection authority, ANSPDCP (www.dataprotection.ro).`,
          ],
        },
      ],
    },
    terms: {
      title: "Terms of use",
      intro: `The rules for using the CYBERAUDIT PRO platform, run by ${or(o.name)}. The contract signed with your organisation takes precedence over this text.`,
      sections: [
        {
          title: "Accounts",
          list: [
            "An account is received by invitation and is personal. It is not lent.",
            "A second authentication factor is mandatory.",
            "Tell us at once if you suspect that somebody else has used your account.",
          ],
        },
        {
          title: "Technical tests only with authorisation",
          text: [
            "Technical checks are made only on systems for which the organisation that owns them gave a written authorisation, within the scope and the period of the authorisation.",
            "Using the platform against systems without this authorisation is forbidden. Access to a computer system without right is a crime.",
          ],
        },
        {
          title: "What is not allowed",
          list: [
            "uploading harmful files or data that you have no right to use;",
            "bypassing security measures or trying to see the data of another organisation;",
            "using the platform for anything other than security audits.",
          ],
        },
        {
          title: "The results of an audit",
          text: [
            "A report describes the situation found on its date, within the agreed scope. It does not guarantee that a system has no other vulnerabilities and is not a certification, unless stated otherwise.",
            "The conclusions belong to the auditor who signs the report.",
          ],
        },
        {
          title: "Confidentiality and availability",
          text: [
            "The data of an audit are confidential and are used only for that audit.",
            "The level of availability, the support and the limits of liability are those in the contract.",
          ],
        },
        {
          title: "Applicable law and contact",
          text: ["Romanian law applies.", `Questions: ${or(o.email)}.`],
        },
      ],
    },
    cookies: {
      title: "Cookies",
      intro: "The platform uses only the cookies it needs to work. It uses no advertising, statistics or third-party cookies, which is why it does not ask for your consent.",
      sections: [
        {
          title: "Which cookies are used",
          list: [
            "ca_session: keeps you signed in; it disappears when you sign out or the session expires;",
            "ca_csrf: stops other sites from sending requests in your name; same duration;",
            "ca_sso and ca_sso_link: only while you sign in through your company, for a few minutes;",
            "NEXT_LOCALE: remembers the language you chose, for one year.",
          ],
        },
        {
          title: "How you can delete them",
          text: ["From the settings of your browser. Without the first two you cannot sign in; the public pages also work without cookies."],
        },
      ],
    },
  };
}

export function legalText(page: LegalPage, locale: "ro" | "en", operator: Operator): LegalText {
  return (locale === "ro" ? ro(operator) : en(operator))[page];
}
