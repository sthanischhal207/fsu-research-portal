(function () {
  var desc = document.getElementById("description");
  var count = document.getElementById("char-count");
  var form = document.getElementById("request-form");
  if (!desc || !count || !form) return;

  function update() { count.textContent = desc.value.trim().length; }
  desc.addEventListener("input", update);
  update();

  form.addEventListener("submit", function (e) {
    var title = form.title.value.trim();
    var ok = title.length >= 5 && desc.value.trim().length >= 20;
    if (!ok) {
      e.preventDefault();
      alert("Please fill the title (5+ chars) and description (20+ chars).");
    }
  });
})();
