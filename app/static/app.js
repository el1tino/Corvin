// Asks before a form marked data-confirm="question" is sent. Lives in a file,
// not in onsubmit="" attributes, because the Content-Security-Policy
// (app/security_headers.py) refuses inline scripts.
document.addEventListener("submit", (event) => {
  const form = event.target;
  const question = form instanceof HTMLFormElement ? form.dataset.confirm : undefined;
  if (question && !window.confirm(question)) {
    event.preventDefault();
  }
});
