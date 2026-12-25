import { $, inr } from '../common.js';
$('emiForm').addEventListener('submit', e => {
  e.preventDefault();
  const P = Number($('p').value), r = Number($('r').value) / 1200, n = Number($('n').value) * 12;
  if (!(P > 0 && r > 0 && n > 0)) return alert('Enter valid positive values.');
  const emi = P * r * (1 + r) ** n / ((1 + r) ** n - 1);
  $('emiVal').textContent = inr(emi);
  $('interestVal').textContent = inr(emi * n - P);
  $('totalVal').textContent = inr(emi * n);
  $('emiResult').classList.remove('d-none');
});
