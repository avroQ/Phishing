// popup.js — UI подтверждения операции аутентификации.
// При открытии опрашивает Service Worker на наличие ожидающих запросов (polling).
// Отображает домен, challenge и кнопки Подтвердить / Отмена.

const noRequestEl = document.getElementById('no-request');
const dialogEl = document.getElementById('confirm-dialog');
const domainDisplay = document.getElementById('domain-display');
const challengeDisplay = document.getElementById('challenge-display');
const btnConfirm = document.getElementById('btn-confirm');
const btnReject = document.getElementById('btn-reject');

let currentRequestId = null;

// Опрашиваем Service Worker каждую секунду в поисках pending-запроса
async function pollForRequest() {
  try {
    const response = await chrome.runtime.sendMessage({ type: 'get-pending-request' });
    if (response && response.pending) {
      showDialog(response);
      return;
    }
  } catch (err) {
    console.warn('[Popup] poll error:', err);
  }
  // Нет запроса — пробуем снова через секунду
  setTimeout(pollForRequest, 1000);
}

function showDialog(data) {
  noRequestEl.classList.add('hidden');
  dialogEl.classList.remove('hidden');

  currentRequestId = data.requestId;

  // Отображаем только хост (без схемы и порта, для краткости)
  let displayDomain = data.domain;
  try {
    displayDomain = new URL(data.domain).host;
  } catch (_e) {
    // оставляем как есть
  }
  domainDisplay.textContent = displayDomain;

  // Показываем первые 16 символов challenge для читаемости
  const challengeShort = data.challenge.length > 32
    ? data.challenge.substring(0, 32) + '...'
    : data.challenge;
  challengeDisplay.textContent = challengeShort;
}

// Подтверждение
btnConfirm.addEventListener('click', async () => {
  if (!currentRequestId) return;
  btnConfirm.disabled = true;
  btnReject.disabled = true;

  await chrome.runtime.sendMessage({
    type: 'confirm-sign',
    requestId: currentRequestId
  });

  window.close();
});

// Отмена
btnReject.addEventListener('click', async () => {
  if (!currentRequestId) return;

  await chrome.runtime.sendMessage({
    type: 'reject-sign',
    requestId: currentRequestId
  });

  window.close();
});

// Запуск опроса при открытии popup
pollForRequest();
