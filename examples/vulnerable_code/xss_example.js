// Example JavaScript XSS and SQL injection patterns (vulnerable vs safe)
const { exec } = require("child_process");

function renderBioVulnerable(userInput) {
  document.getElementById("bio").innerHTML = "<div>" + userInput + "</div>";
}

function renderBioSafe(userInput) {
  document.getElementById("bio").textContent = userInput;
}

function runCmdVulnerable(req) {
  exec("ls " + req.query.dir);
}

function queryUserVulnerable(db, req) {
  return db.query(`SELECT * FROM users WHERE id = ${req.params.id}`);
}
