(function () {
    'use strict';

    function decodeBase64Url(value) {
        const base64 = value.replace(/-/g, '+').replace(/_/g, '/');
        return Uint8Array.from(window.atob(base64), function (character) {
            return character.charCodeAt(0);
        });
    }

    function encodeBase64Url(buffer) {
        const bytes = new Uint8Array(buffer);
        let binary = '';
        for (const byte of bytes) {
            binary += String.fromCharCode(byte);
        }
        return window.btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
    }

    function parseOptions(options, create) {
        const parse = create
            ? PublicKeyCredential.parseCreationOptionsFromJSON
            : PublicKeyCredential.parseRequestOptionsFromJSON;
        if (typeof parse === 'function') {
            return parse.call(PublicKeyCredential, options);
        }

        const publicKey = Object.assign({}, options, {
            challenge: decodeBase64Url(options.challenge)
        });
        if (create) {
            publicKey.user = Object.assign({}, options.user, {
                id: decodeBase64Url(options.user.id)
            });
        }
        const credentialList = create ? 'excludeCredentials' : 'allowCredentials';
        if (options[credentialList]) {
            publicKey[credentialList] = options[credentialList].map(function (credential) {
                return Object.assign({}, credential, { id: decodeBase64Url(credential.id) });
            });
        }
        return publicKey;
    }

    function serializeCredential(credential, create) {
        // Serialize the required binary fields directly. Extension-provided credentials
        // can differ in their optional methods and JSON representation.
        const response = credential.response;
        const result = { clientDataJSON: encodeBase64Url(response.clientDataJSON) };
        if (create) {
            result.attestationObject = encodeBase64Url(response.attestationObject);
        } else {
            result.authenticatorData = encodeBase64Url(response.authenticatorData);
            result.signature = encodeBase64Url(response.signature);
            result.userHandle = response.userHandle == null ? null : encodeBase64Url(response.userHandle);
        }
        const rawId = encodeBase64Url(credential.rawId);
        return {
            id: rawId,
            rawId: rawId,
            type: credential.type,
            response: result
        };
    }

    function connect(button, field, message, encoded, create) {
        const status = document.createElement('p');
        status.className = 'plugin_twofactorpasskey_status';
        status.setAttribute('role', 'alert');
        message.after(status);

        let payload;
        try {
            payload = JSON.parse(new TextDecoder().decode(decodeBase64Url(encoded)));
        } catch (error) {
            button.disabled = true;
            status.textContent = 'Could not load passkey options.';
            return;
        }

        button.textContent = payload.button;
        const supported = window.isSecureContext && window.PublicKeyCredential &&
            navigator.credentials && typeof navigator.credentials[create ? 'create' : 'get'] === 'function';
        if (!supported) {
            button.disabled = true;
            status.textContent = payload.unsupported;
            return;
        }

        let pending = false;
        let submitting = false;
        button.form.addEventListener('submit', async function (event) {
            if (submitting || (event.submitter && event.submitter !== button)) return;
            event.preventDefault();
            if (pending) return;
            pending = true;
            status.textContent = '';
            button.setAttribute('aria-disabled', 'true');
            try {
                let options = payload.options;
                if (create) {
                    const form = button.form;
                    const data = new FormData(form);
                    data.set('passkey_begin', '1');
                    data.delete('passkey_response');
                    data.delete('credential_label');
                    const response = await fetch(form.action, {
                        method: 'POST', body: data, mode: 'same-origin', redirect: 'error'
                    });
                    const result = await response.json();
                    if (!response.ok || !result.options) {
                        status.textContent = result.error || payload.error;
                        form.elements.passkey_password.select();
                        return;
                    }
                    options = result.options;
                }
                const publicKey = parseOptions(options, create);
                const credential = create
                    ? await navigator.credentials.create({ publicKey: publicKey })
                    : await navigator.credentials.get({ publicKey: publicKey });
                field.value = JSON.stringify(serializeCredential(credential, create));
                submitting = true;
                if (create) button.form.elements.passkey_password.disabled = true;
                button.form.requestSubmit(button);
            } catch (error) {
                status.textContent = payload.error;
            } finally {
                submitting = false;
                pending = false;
                field.value = '';
                if (create) button.form.elements.passkey_password.disabled = false;
                button.removeAttribute('aria-disabled');
            }
        });
    }

    function initialize() {
        document.querySelectorAll('input[type="hidden"][name="2fa_provider"][value="twofactorpasskey"]')
            .forEach(function (provider) {
                const form = provider.form;
                if (!form) return;
                const code = form.querySelector('input[name="2fa_code"]');
                const button = form.querySelector('button[name="2fa"]');
                if (!code || !button) return;
                const label = code.closest('label') || code;
                const message = label.previousElementSibling;
                if (!message || message.tagName !== 'P') return;
                const match = /\s*\[passkey:([A-Za-z0-9_-]+)\]\s*$/.exec(message.textContent);
                if (!match) return;

                const field = document.createElement('input');
                field.type = 'hidden';
                field.name = code.name;
                const restoreFocus = document.activeElement === code;
                label.replaceWith(field);
                message.textContent = message.textContent.slice(0, match.index);
                connect(button, field, message, match[1], false);
                if (restoreFocus && !button.disabled) button.focus();
            });

        document.querySelectorAll('[data-passkey-create]').forEach(function (message) {
            const form = message.closest('form');
            if (!form) return;
            const field = form.querySelector('input[type="hidden"][name="passkey_response"]');
            const button = form.querySelector('button[name="twofactor_submit"]');
            if (!field || !button) return;
            form.elements.passkey_password.required = true;
            const cancel = form.querySelector('button[name="twofactor_delete"]');
            if (cancel) cancel.formNoValidate = true;
            connect(button, field, message, message.dataset.passkeyCreate, true);
        });
    }

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', initialize);
    } else {
        initialize();
    }
}());
