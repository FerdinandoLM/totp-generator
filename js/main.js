/* FLMLAB — Generatore TOTP (logica interfaccia)
 * Autore: FerdinandoLM
 */
(function () {
    'use strict';

    var secretInput = document.getElementById('secret');
    var digitsInput = document.getElementById('digits');
    var periodInput = document.getElementById('period');
    var algorithmSelect = document.getElementById('algorithm');

    var generatedCodeEl = document.getElementById('generated-code');
    var copyCodeBtn = document.getElementById('copy-generated-code');
    var copyLinkBtn = document.getElementById('copy-link');
    var generateSecretBtn = document.getElementById('generate-secret');

    var secondsLeftEl = document.getElementById('seconds-left');
    var countdownBar = document.getElementById('countdown-bar');
    var statusPill = document.getElementById('status-pill');

    var qrCodeCanvas = document.getElementById('qrcode');
    var qrEmptyEl = document.getElementById('qr-empty');
    var qrCodeWarnings = document.getElementById('qrcode-warnings');
    var otpauthPreview = document.getElementById('otpauth-uri');
    var toastEl = document.getElementById('toast');

    var toastTimer = null;
    var lastQrUri = '';

    function showToast(msg) {
        if (!toastEl) return;
        toastEl.textContent = msg;
        toastEl.classList.add('show');
        clearTimeout(toastTimer);
        toastTimer = setTimeout(function () {
            toastEl.classList.remove('show');
        }, 2800);
    }

    function emptyElement(el) {
        while (el.firstChild) {
            el.removeChild(el.firstChild);
        }
    }

    function parseBoundedInt(raw, min, max) {
        var trimmed = String(raw || '').trim();
        if (!trimmed) return null;
        var n = Number(trimmed);
        if (!isFinite(n) || Math.floor(n) !== n || n < min || n > max) {
            return null;
        }
        return n;
    }

    function cleanSecret(raw) {
        return String(raw || '').trim().toUpperCase().replace(/\s+/g, '');
    }

    function copyText(text, okMessage) {
        if (!text) return;
        if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
            navigator.clipboard.writeText(text).then(function () {
                showToast(okMessage);
            }).catch(function () {
                fallbackCopy(text, okMessage);
            });
        } else {
            fallbackCopy(text, okMessage);
        }
    }

    function fallbackCopy(text, okMessage) {
        var ta = document.createElement('textarea');
        ta.value = text;
        ta.setAttribute('readonly', '');
        ta.style.position = 'fixed';
        ta.style.opacity = '0';
        document.body.appendChild(ta);
        ta.select();
        try {
            document.execCommand('copy');
            showToast(okMessage);
        } catch (err) {
            showToast('Impossibile copiare negli appunti');
        }
        document.body.removeChild(ta);
    }

    function loadUrlParameters() {
        var params = new URLSearchParams(window.location.search);
        var s = params.get('secret');
        var d = params.get('digits');
        var p = params.get('period');
        var a = params.get('algorithm');

        if (s) secretInput.value = cleanSecret(s);
        if (d) digitsInput.value = d;
        if (p) periodInput.value = p;
        if (a && ['SHA-1', 'SHA-256', 'SHA-512'].indexOf(a) !== -1) {
            algorithmSelect.value = a;
        }
    }

    function storeUrlParameters() {
        try {
            var secret = cleanSecret(secretInput.value);
            var url = new URL(window.location.href);
            if (!secret) {
                url.search = '';
            } else {
                var params = new URLSearchParams();
                params.set('secret', secret);
                params.set('digits', digitsInput.value.trim());
                params.set('period', periodInput.value.trim());
                params.set('algorithm', algorithmSelect.value);
                url.search = params.toString();
            }
            window.history.replaceState(null, '', url.toString());
        } catch (err) {
            // Ignora eventuali restrizioni su file://
        }
    }

    function renderCodeParts(token, digits) {
        emptyElement(generatedCodeEl);
        var groupSize = (digits === 4 || digits === 8) ? 4 : 3;
        var rest = token;
        while (rest.length > 0) {
            var span = document.createElement('span');
            span.className = 'code-group';
            span.textContent = rest.substring(0, groupSize);
            generatedCodeEl.appendChild(span);
            rest = rest.substring(groupSize);
        }
        generatedCodeEl.dataset.rawCode = token;
    }

    function updateStatus(state, message) {
        if (!statusPill) return;
        statusPill.textContent = message;
        statusPill.classList.remove('good', 'bad', 'warn');
        if (state) {
            statusPill.classList.add(state);
        }
    }

    function updateResult() {
        var secret = cleanSecret(secretInput.value);
        var digits = parseBoundedInt(digitsInput.value, 3, 9);
        var period = parseBoundedInt(periodInput.value, 1, 360);
        var algorithm = algorithmSelect.value;

        if (!secret) {
            var placeholderDigits = digits !== null ? digits : 6;
            renderCodeParts(new Array(placeholderDigits + 1).join('-'), placeholderDigits);
            generatedCodeEl.dataset.rawCode = '';
            generatedCodeEl.classList.remove('is-invalid');
            generatedCodeEl.classList.add('is-placeholder');
            secondsLeftEl.textContent = 'Inserisci una chiave segreta o genera una nuova chiave';
            countdownBar.style.width = '0%';
            countdownBar.classList.remove('expiring');
            copyCodeBtn.disabled = true;
            if (copyLinkBtn) copyLinkBtn.disabled = true;
            updateStatus('', 'In attesa di chiave');
            return;
        }

        var decoded = window.FLMTotp.decodeBase32(secret);
        var isValid = decoded !== null && digits !== null && period !== null;

        if (isValid) {
            var now = Date.now();
            var token = window.FLMTotp.generateTOTP(secret, {
                digits: digits,
                period: period,
                algorithm: algorithm,
                timestamp: now
            });

            renderCodeParts(token, digits);
            generatedCodeEl.classList.remove('is-invalid', 'is-placeholder');

            var elapsed = (now / 1000) % period;
            var remainingExact = period - elapsed;
            var secondsLeft = Math.ceil(remainingExact);
            if (secondsLeft <= 0) secondsLeft = period;

            secondsLeftEl.textContent = secondsLeft === 1
                ? 'Scade tra 1 secondo'
                : 'Scade tra ' + secondsLeft + ' secondi';

            var pct = Math.max(0, Math.min(100, (remainingExact / period) * 100));
            countdownBar.style.width = pct.toFixed(1) + '%';
            countdownBar.classList.toggle('expiring', secondsLeft <= Math.min(5, Math.floor(period / 3)));

            copyCodeBtn.disabled = false;
            if (copyLinkBtn) copyLinkBtn.disabled = false;
            updateStatus('good', 'Chiave valida · ' + algorithm);
        } else {
            emptyElement(generatedCodeEl);
            generatedCodeEl.textContent = 'Parametri non validi';
            generatedCodeEl.dataset.rawCode = '';
            generatedCodeEl.classList.remove('is-placeholder');
            generatedCodeEl.classList.add('is-invalid');
            secondsLeftEl.textContent = !decoded
                ? 'Chiave segreta non valida (usa solo caratteri Base32: A-Z, 2-7)'
                : 'Controlla cifre (3–9) e periodo (1–360 s)';
            countdownBar.style.width = '0%';
            countdownBar.classList.remove('expiring');
            copyCodeBtn.disabled = true;
            if (copyLinkBtn) copyLinkBtn.disabled = true;
            updateStatus('bad', 'Configurazione non valida');
        }
    }

    function updateQrCode() {
        var issuer = 'FLMLAB';
        var secret = cleanSecret(secretInput.value);
        var digits = parseBoundedInt(digitsInput.value, 3, 9);
        var period = parseBoundedInt(periodInput.value, 1, 360);
        var algorithmRaw = algorithmSelect.value;
        var algorithm = algorithmRaw.replace('-', '');
        var decoded = secret ? window.FLMTotp.decodeBase32(secret) : null;

        var warnings = [];
        if (digits !== null && digits !== 6 && digits !== 8) {
            warnings.push('Il numero di cifre "' + digits + '" non è supportato da tutte le app Authenticator.');
        }
        if (algorithm !== 'SHA1') {
            warnings.push('L’algoritmo "' + algorithmRaw + '" non è supportato da tutte le app Authenticator.');
        }
        if (period !== null && period !== 30) {
            warnings.push('Il periodo di "' + period + ' secondi" non è supportato da tutte le app Authenticator.');
        }

        emptyElement(qrCodeWarnings);
        if (warnings.length > 0) {
            qrCodeWarnings.classList.remove('hidden');
            for (var i = 0; i < warnings.length; i++) {
                var p = document.createElement('div');
                p.textContent = '⚠ ' + warnings[i];
                qrCodeWarnings.appendChild(p);
            }
        } else {
            qrCodeWarnings.classList.add('hidden');
        }

        if (!decoded || digits === null || period === null) {
            var ctx = qrCodeCanvas.getContext('2d');
            if (ctx) {
                ctx.clearRect(0, 0, qrCodeCanvas.width, qrCodeCanvas.height);
            }
            qrCodeCanvas.classList.add('hidden');
            if (qrEmptyEl) qrEmptyEl.classList.remove('hidden');
            if (otpauthPreview) {
                otpauthPreview.textContent = '';
                otpauthPreview.classList.add('hidden');
            }
            lastQrUri = '';
            return;
        }

        var uri = 'otpauth://totp/' + encodeURIComponent(issuer) +
            '?issuer=' + encodeURIComponent(issuer) +
            '&secret=' + encodeURIComponent(secret) +
            '&digits=' + digits +
            '&period=' + period +
            '&algorithm=' + algorithm;

        if (otpauthPreview) {
            otpauthPreview.textContent = uri;
            otpauthPreview.classList.remove('hidden');
        }

        if (uri === lastQrUri) {
            return;
        }
        lastQrUri = uri;
        qrCodeCanvas.classList.remove('hidden');
        if (qrEmptyEl) qrEmptyEl.classList.add('hidden');

        if (window.QRCode && typeof window.QRCode.toCanvas === 'function') {
            window.QRCode.toCanvas(qrCodeCanvas, uri, {
                width: 210,
                margin: 2,
                color: {
                    dark: '#0b1d3a',
                    light: '#ffffff'
                }
            }, function (err) {
                if (err) {
                    console.error(err);
                }
            });
            qrCodeCanvas.title = uri;
        }
    }

    function onControlChange() {
        updateResult();
        storeUrlParameters();
        updateQrCode();
    }

    function bindEvents() {
        var onSecretInput = function () {
            var pos = secretInput.selectionStart;
            var cleaned = secretInput.value.toUpperCase();
            if (cleaned !== secretInput.value) {
                secretInput.value = cleaned;
                if (pos != null) {
                    try { secretInput.setSelectionRange(pos, pos); } catch (e) { /* noop */ }
                }
            }
            onControlChange();
        };

        secretInput.addEventListener('input', onSecretInput);
        secretInput.addEventListener('change', function () {
            secretInput.value = cleanSecret(secretInput.value);
            onControlChange();
        });

        function restoreDefaultOnBlur(input, min, max, fallback) {
            if (parseBoundedInt(input.value, min, max) === null) {
                input.value = String(fallback);
                onControlChange();
            }
        }

        digitsInput.addEventListener('input', onControlChange);
        digitsInput.addEventListener('change', onControlChange);
        digitsInput.addEventListener('blur', function () {
            restoreDefaultOnBlur(digitsInput, 3, 9, 6);
        });

        periodInput.addEventListener('input', onControlChange);
        periodInput.addEventListener('change', onControlChange);
        periodInput.addEventListener('blur', function () {
            restoreDefaultOnBlur(periodInput, 1, 360, 30);
        });

        algorithmSelect.addEventListener('change', onControlChange);

        copyCodeBtn.addEventListener('click', function () {
            var raw = generatedCodeEl.dataset.rawCode;
            if (raw) {
                copyText(raw, 'Codice ' + raw + ' copiato negli appunti');
            }
        });

        generatedCodeEl.addEventListener('click', function () {
            var raw = generatedCodeEl.dataset.rawCode;
            if (raw) {
                copyText(raw, 'Codice ' + raw + ' copiato negli appunti');
            }
        });

        if (copyLinkBtn) {
            copyLinkBtn.addEventListener('click', function () {
                storeUrlParameters();
                copyText(window.location.href, 'Link con i parametri copiato negli appunti');
            });
        }

        if (generateSecretBtn) {
            generateSecretBtn.addEventListener('click', function () {
                secretInput.value = window.FLMTotp.generateRandomSecret(20);
                onControlChange();
                showToast('Nuova chiave segreta casuale generata');
            });
        }
    }

    loadUrlParameters();
    bindEvents();
    updateResult();
    updateQrCode();
    setInterval(updateResult, 250);
})();
