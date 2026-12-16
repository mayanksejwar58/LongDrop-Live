// All DOM updates live here. Other modules use these helpers instead of touching the DOM.
export const $ = (id) => document.getElementById(id);
export const show = (id, visible = true) => {
  const element = $(id);
  if (element) element.hidden = !visible;
};
export const setStatus = (text) => { if ($('status')) $('status').textContent = text; };
export const setConnection = (text) => { if ($('connection')) $('connection').textContent = text; };
export const setEncryption = (text) => { if ($('encryption')) $('encryption').textContent = text; };
export const setShaStatus = (text) => { if ($('shaStatus')) $('shaStatus').textContent = text; };
export const setHmacStatus = (text) => { if ($('hmacStatus')) $('hmacStatus').textContent = text; };
export const setTamper = (text) => {
  if (!$('tamperAlert')) return;
  $('tamperAlert').textContent = text;
  show('tamperAlert', Boolean(text));
};

export function formatBytes(n) {
  if (n >= 1024 ** 3) return `${(n / 1024 ** 3).toFixed(2)} GB`;
  if (n >= 1024 ** 2) return `${(n / 1024 ** 2).toFixed(1)} MB`;
  if (n >= 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${n} B`;
}

export function formatTime(seconds) {
  if (!Number.isFinite(seconds) || seconds < 0) return 'Calculating remaining time';
  if (seconds < 60) return `${Math.ceil(seconds)} sec remaining`;
  if (seconds < 3600) return `${Math.floor(seconds / 60)} min ${Math.ceil(seconds % 60)} sec remaining`;
  return `${Math.floor(seconds / 3600)} hr ${Math.floor((seconds % 3600) / 60)} min remaining`;
}

export function showFile(name, size) {
  if ($('fileinfo')) $('fileinfo').textContent = `${name} (${formatBytes(size)})`;
  show('details');
}

export function showProgress({ done, total, speed, eta }, label) {
  const percent = total ? Math.min(100, Math.floor((done / total) * 100)) : 100;
  show('progress');
  if ($('bar')) $('bar').value = percent;
  if ($('percent')) $('percent').textContent = `${percent}%`;
  if ($('amount')) $('amount').textContent = `${formatBytes(done)} of ${formatBytes(total)} · ${label}`;
  if ($('speed')) $('speed').textContent = speed > 0 ? `${formatBytes(speed)}/s` : 'Measuring speed';
  if ($('eta')) $('eta').textContent = done < total ? formatTime(eta) : 'Completed';
}
