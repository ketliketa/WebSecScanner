# Analizues i Sigurisë së Faqeve Web

Aplikacion web që analizon faqet e tjera për **sigurinë e informacionit** dhe **përputhshmërinë** me praktika bazë: HTTPS/SSL, headers sigurie dhe prania e politikës së privatësisë/termave.

## Si funksionon

1. Përdoruesi vendos një **URL** të faqes që dëshiron të analizohet.
2. Sistemi kontrollon:
   - **HTTPS / SSL** – nëse faqja përdor lidhje të sigurt dhe certifikat të vlefshëm
   - **Headers sigurie** – Content-Security-Policy, X-Frame-Options, X-Content-Type-Options, HSTS, Referrer-Policy, Permissions-Policy
   - **Politika privatësie / kushtet e përdorimit** – nëse ka lidhje të dukshme për to në faqe
3. Gjenerohet një **raport** me pikat e forta, paralajmërimet dhe rekomandimet.

## Teknologjitë

- **Frontend:** HTML, CSS, JavaScript (input + vizualizim raporti)
- **Backend:** Python, Flask
- **Biblioteka:** `requests`, `BeautifulSoup` për tërheqjen e faqes dhe analizën e headers/HTML
- **Opsionale:** SQLite për ruajtjen e raporteve (`reports.db`)

## Instalimi dhe ekzekutimi

### 1. Krijo një mjedis virtual (rekomandohet)

```bash
python -m venv venv
venv\Scripts\activate
```

### 2. Instalo varësitë

```bash
pip install -r requirements.txt
```

### 3. Nis serverin

```bash
python app.py
```

Aplikacioni hapet në: **http://127.0.0.1:5000**

## API

- **POST /api/analyze** – Body JSON: `{ "url": "https://example.com" }`. Kthen raportin e analizës.
- **GET /api/reports** – Liston raportet e ruajtura (të fundit 50).

## Shënime

- Ky mjet bën një **kontroll bazë**; për audit të plotë sigurie duhet konsultuar me specialistë.
- Disa faqe mund të bllokojnë ose të kufizojnë requester-at automatike; rezultatet varen nga faqja e analizuar.
