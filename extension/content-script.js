// content-script.js — Транспортный адаптер между веб-страницей и Service Worker.
// Не имеет доступа к ключам. Только пересылает сообщения.
// Работает только на доменах, указанных в manifest.json (host_permissions).
// Content Script функционирует как мост между недоверенной веб-страницей и доверенным Service Worker.
// Классифицируется как «недоверенный транспортный адаптер».

// Прослушиваем DOM-события от страницы.
// Страница диспатчит CustomEvent на document, Content Script пересылает их в SW.

// ---- Аутентификация (sign-request) ----
//запрос аутентификации domain-auth-request
document.addEventListener('domain-auth-request', async (event) => {
  const { challenge, domain, timestamp } = event.detail;

  try {
    const response = await chrome.runtime.sendMessage({
      type: 'sign-request',
      challenge,
      domain,
      timestamp
    });

    // ответ аутентификации domain-auth-response
    document.dispatchEvent(new CustomEvent('domain-auth-response', {
      detail: response
    }));
  } catch (err) {
    document.dispatchEvent(new CustomEvent('domain-auth-response', {
      detail: { type: 'sign-error', error: err.message }
    }));
  }
});

// ---- Регистрация ключа ----
// Передаём текущий origin для привязки доменного ключа 
document.addEventListener('domain-register-request', async (event) => {
  const domain = (event.detail && event.detail.domain) || window.location.origin;

  try {
    const response = await chrome.runtime.sendMessage({
      type: 'generate-and-register',
      domain: domain
    });

    document.dispatchEvent(new CustomEvent('domain-register-response', {
      detail: response
    }));
  } catch (err) {
    document.dispatchEvent(new CustomEvent('domain-register-response', {
      detail: { type: 'register-response', error: err.message }
    }));
  }
});

// ---- Запрос публичного ключа ----
document.addEventListener('domain-get-public-key-request', async () => {
  try {
    const response = await chrome.runtime.sendMessage({
      type: 'get-public-key'
    });

    document.dispatchEvent(new CustomEvent('domain-get-public-key-response', {
      detail: response
    }));
  } catch (err) {
    document.dispatchEvent(new CustomEvent('domain-get-public-key-response', {
      detail: { type: 'public-key-response', publicKey: null }
    }));
  }
});
