(function () {
  const form = document.getElementById('login-form');
  const error = document.getElementById('login-error');
  const toggle = document.getElementById('toggle-password');
  const password = document.getElementById('password');

  const errParam = new URLSearchParams(location.search).get('error');
  if (errParam) {
    error.hidden = false;
    if (errParam === '2') error.querySelector('span').textContent = 'Too many failed attempts. Please wait 5 minutes.';
  }
  if (new URLSearchParams(location.search).get('changed') === '1') {
    error.className = 'alert alert-success';
    error.hidden = false;
    error.querySelector('span').textContent = 'Password updated. Sign in with your new password.';
  }
  form.addEventListener('submit', function (event) {
    const user = form.username.value.trim();
    const pass = form.password.value;
    if (!user || !pass) {
      event.preventDefault();
      error.hidden = false;
      error.querySelector('span').textContent = 'Enter both username and password.';
    }
  });
  toggle.addEventListener('click', function () {
    const show = password.type === 'password';
    password.type = show ? 'text' : 'password';
    toggle.setAttribute('aria-pressed', String(show));
    toggle.setAttribute('aria-label', show ? 'Hide password' : 'Show password');
  });
})();
