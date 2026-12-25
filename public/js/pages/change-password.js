import { $, api, onSubmit } from '../common.js';
const form = $('passForm');
onSubmit(form, $('passMsg'), async () => {
  if ($('new1').value !== $('new2').value) throw new Error('New passwords do not match.');
  await api('password', { old: $('old').value, password: $('new1').value });
  form.reset();
  return '✅ Password updated. Your other devices have been signed out.';
});
