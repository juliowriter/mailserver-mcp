// Asks before actions that are hard to undo.
document.addEventListener("submit", function (e) {
  var ask = e.submitter && e.submitter.dataset.ask || e.target.dataset.ask;
  if (ask && !window.confirm(ask)) e.preventDefault();
});
