/**
 * Run against a disposable English DokuWiki on localhost, with the attribute,
 * twofactor and twofactorpasskey plugins enabled and twofactor set to opt-in.
 * Create a disposable user without any configured second factors. Set up a
 * page readable only by signed-in users and enable the password reset form.
 *
 * npm install --prefix /tmp/dokuwiki-browser-test playwright-core
 * export NODE_PATH=/tmp/dokuwiki-browser-test/node_modules
 * export DOKUWIKI_TEST_URL='http://localhost:18645/doku.php?id=protected'
 * export DOKUWIKI_TEST_USER='passkeytest'
 * export DOKUWIKI_TEST_PASSWORD='disposable-dokuwiki-test'
 * export DOKUWIKI_TEST_PAGE_TEXT='Disposable authenticated browser test content'
 * export CHROME_BIN='/usr/bin/google-chrome'
 * node tools/browser-test.mjs
 * DOKUWIKI_TEST_PROTOCOL=u2f node tools/browser-test.mjs
 */

import assert from 'node:assert/strict';
import { createRequire } from 'node:module';

const { chromium } = createRequire(import.meta.url)('playwright-core');
const {
    DOKUWIKI_TEST_URL: url,
    DOKUWIKI_TEST_USER: user,
    DOKUWIKI_TEST_PASSWORD: password,
    DOKUWIKI_TEST_PAGE_TEXT: pageText,
    DOKUWIKI_TEST_PROTOCOL: protocol = 'ctap2',
    CHROME_BIN: executablePath = '/usr/bin/google-chrome',
} = process.env;

assert(url && user && password && pageText, 'Set the DokuWiki test fixture variables documented above.');
const wiki = new URL(url);
assert(wiki.hostname === 'localhost', 'Use a disposable DokuWiki fixture on localhost.');
assert(wiki.searchParams.has('id'), 'Include the protected wiki page ID in the test URL.');
assert(['ctap2', 'u2f'].includes(protocol), 'Use the ctap2 or u2f protocol.');
const platformAuthenticator = protocol === 'ctap2';

const browser = await chromium.launch({ executablePath });
try {
    const page = await browser.newPage();
    page.setDefaultTimeout(10_000);
    const cdp = await page.context().newCDPSession(page);
    await cdp.send('WebAuthn.enable');
    const { authenticatorId } = await cdp.send('WebAuthn.addVirtualAuthenticator', {
        options: {
            protocol,
            transport: platformAuthenticator ? 'internal' : 'usb',
            hasResidentKey: platformAuthenticator,
            hasUserVerification: platformAuthenticator,
            isUserVerified: platformAuthenticator,
            automaticPresenceSimulation: true,
        },
    });

    const protectedContent = page.getByText(pageText, { exact: true });
    const passkeyChallenge = page.locator('.plugin_twofactor_login')
        .getByRole('button', { name: 'Use a passkey' });
    const settings = page.getByRole('link', { name: 'Two-Factor Settings' });
    const availablePasskeys = page.locator('select[name=provider] option[value=twofactorpasskey]');
    const configuredPasskeys = page.locator('input[type=radio][name=provider][value=twofactorpasskey]');

    function actionUrl(action) {
        const target = new URL(wiki);
        target.searchParams.set('do', action);
        return target.toString();
    }

    async function login() {
        await page.goto(actionUrl('login'));
        const form = page.locator('#dw__login');
        await form.locator('input[name=u]').fill(user);
        await form.locator('input[name=p]').fill(password);
        await form.getByRole('button').click();
    }

    async function logout() {
        await page.getByRole('link', { name: 'Log Out' }).click();
        await page.getByRole('link', { name: 'Log In' }).waitFor();
    }

    async function confirmPasskey() {
        await passkeyChallenge.waitFor();
        assert.equal(await protectedContent.count(), 0, 'Password alone exposed the protected page.');
        await passkeyChallenge.click();
        await protectedContent.waitFor();
    }

    await page.goto(wiki.toString());
    assert.equal(await protectedContent.count(), 0, 'The fixture page must require login.');
    assert(await page.evaluate(() => isSecureContext && !!window.PublicKeyCredential));
    await login();
    await protectedContent.waitFor();
    await settings.click();
    await availablePasskeys.waitFor({ state: 'attached' });
    await page.locator('.plugin_twofactor_profile select[name=provider]').selectOption('twofactorpasskey');
    await page.locator('button[name=twofactor_setup]').click();

    const keyName = 'Proton Pass';
    const setup = page.locator('form.provider-twofactorpasskey');
    const label = setup.locator('[name=credential_label][autocomplete=off]');
    await label.fill(keyName);
    const before = await page.evaluate(() => performance.timeOrigin);
    await setup.locator('input[name=passkey_password]').fill(password + '-incorrect');
    await setup.locator('button[name=twofactor_submit]').click();
    await page.getByText('The wiki could not confirm your password.', { exact: false }).waitFor();
    assert.equal(await page.evaluate(() => performance.timeOrigin), before);
    assert.equal(await label.inputValue(), keyName);
    assert.equal((await cdp.send('WebAuthn.getCredentials', { authenticatorId })).credentials.length, 0);
    await setup.locator('input[name=passkey_password]').fill(password);
    await setup.getByRole('button', { name: 'Add a passkey' }).click();
    await confirmPasskey();
    const { credentials } = await cdp.send('WebAuthn.getCredentials', { authenticatorId });
    assert.equal(credentials.length, 1, 'Expected one credential in the virtual authenticator.');

    await logout();
    await page.goto(actionUrl('resendpwd'));
    const resetForm = page.locator('#dw__resendpwd');
    await resetForm.locator('input[name=login]').fill(user);
    await resetForm.getByRole('button').click();
    await page.getByRole('heading', { name: 'Two-Factor Confirmation' }).waitFor();
    await passkeyChallenge.waitFor();

    // Reject the WebAuthn promise as the browser does when the user cancels.
    await page.evaluate(() => {
        navigator.credentials.get = async () => {
            throw new DOMException('Cancelled by the user', 'NotAllowedError');
        };
    });
    let submittedAfterCancel = false;
    const watchForSubmit = request => {
        if (request.method() === 'POST' && new URL(request.url()).pathname === wiki.pathname) {
            submittedAfterCancel = true;
        }
    };
    page.on('request', watchForSubmit);
    await passkeyChallenge.click();
    await page.locator('.plugin_twofactorpasskey_status')
        .getByText('Passkey operation cancelled or unsuccessful.', { exact: false }).waitFor();
    assert.equal(submittedAfterCancel, false, 'Cancelling WebAuthn submitted the password reset.');
    assert.equal(await passkeyChallenge.isEnabled(), true);
    page.off('request', watchForSubmit);

    await login();
    await confirmPasskey();
    await settings.click();
    await configuredPasskeys.waitFor({ state: 'attached' });
    const panel = page.locator('section.plugin_twofactorpasskey');
    assert.deepEqual(await panel.locator('h3').allTextContents(), ['Existing passkeys', 'Add new passkey']);
    assert(await page.evaluate(() => Boolean(document.querySelector('.plugin_twofactor_profile h1')
        .compareDocumentPosition(document.querySelector('.plugin_twofactorpasskey h2'))
        & Node.DOCUMENT_POSITION_FOLLOWING)));
    await cdp.send('WebAuthn.removeVirtualAuthenticator', { authenticatorId });
    await cdp.send('WebAuthn.addVirtualAuthenticator', {
        options: { protocol, transport: 'usb', automaticPresenceSimulation: true },
    });
    const another = panel.locator('form').filter({ has: page.locator('button[name=twofactor_submit]') });
    await another.locator('input[name=passkey_password]').fill(password);
    await another.locator('[name=credential_label]').fill('KeePass XC');
    const verification = async () => (await page.context().cookies(url)).find(c => c.name.startsWith('2FA'));
    const beforeEnrollment = await verification();
    assert(beforeEnrollment);
    await another.locator('button[name=twofactor_submit]').click();
    const second = panel.locator('details').filter({ hasText: 'KeePass XC' });
    await second.locator('summary').waitFor();
    assert((await verification())?.value === beforeEnrollment.value, 'Enrollment changed the 2FA cookie');
    assert.equal(await passkeyChallenge.count(), 0);
    assert.equal(await panel.locator('summary').count(), 2);
    const removal = page.locator('section.plugin_twofactorpasskey details').filter({ hasText: keyName });
    await removal.locator('summary').click();
    await removal.locator('input[name=passkey_password]').fill(password + '-incorrect');
    await removal.getByRole('button', { name: 'Remove passkey' }).click();
    await page.getByText('Passkey operation cancelled or unsuccessful.', { exact: false }).waitFor();
    await configuredPasskeys.waitFor({ state: 'attached' });

    await removal.locator('summary').click();
    await removal.locator('input[name=passkey_password]').fill(password);
    await removal.getByRole('button', { name: 'Remove passkey' }).click();
    await confirmPasskey();
    await settings.click();
    assert.equal(await removal.count(), 0);
    await second.locator('summary').click();
    await second.locator('input[name=passkey_password]').fill(password);
    await second.getByRole('button', { name: 'Remove passkey' }).click();
    await availablePasskeys.waitFor({ state: 'attached' });
    assert.equal(await configuredPasskeys.count(), 0);
    await logout();
    await login();
    await protectedContent.waitFor();

    console.log(`Passed ${protocol} enrollment, login, reset cancellation and password-confirmed removal.`);
} finally {
    await browser.close();
}
