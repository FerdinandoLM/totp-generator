# Generatore TOTP — FLMLAB

Strumento web locale e indipendente per generare codici monouso **TOTP (RFC 6238)** e relativi **QR Code (`otpauth://`)** direttamente nel browser, compatibile con app come Google Authenticator, Microsoft Authenticator e Authy.

Realizzato da **[FerdinandoLM](https://github.com/FerdinandoLM)** con lo stile grafico di **FLMLAB**.

## Funzionalità

- Generazione TOTP conforme a **RFC 6238 / RFC 4226** (algoritmi `SHA-1`, `SHA-256`, `SHA-512`)
- Configurazione personalizzabile di chiave segreta Base32, numero di cifre (`3–9`) e periodo (`1–360` secondi)
- Generatore di chiavi segrete casuali da 160 bit (`crypto.getRandomValues`)
- Esportazione immediata del QR Code in formato `otpauth://`
- Sincronizzazione dei parametri nell'URL per salvare configurazioni nei preferiti
- **100% locale e zero dipendenze**: nessuna chiamata verso server esterni, nessun build step richiesto

## Struttura del progetto

```text
.
├── index.html
├── favicon.svg
├── css/
│   └── style.css
├── js/
│   ├── main.js
│   ├── qrcode.js
│   └── totp.js
├── LICENSE
└── README.md
```

## Utilizzo

Apri direttamente [`index.html`](index.html) nel browser oppure pubblica la repository tramite **GitHub Pages** dalla root del branch principale.

## Licenza

Distribuito con licenza [MIT](LICENSE) — © 2026 [FerdinandoLM](https://github.com/FerdinandoLM).
