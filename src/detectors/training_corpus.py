"""Curated training corpus with vulnerable, safe, and hard-negative pairs + family groups."""

from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Any, Dict, List


def get_balanced_training_corpus() -> List[Dict[str, Any]]:
    """
    Return a realistic, balanced corpus including:
    - True vulnerable patterns across 7 languages
    - Patched / sanitized counterparts
    - Hard negatives (benign code containing dangerous-looking keywords, docstrings,
      constant commands, custom .execute() calls, and safe wrappers)
    Each sample includes a `group` tag so cross-validation evaluates generalization
    across unseen vulnerability families/templates rather than memorization.
    """
    return [
        # --- SQL Injection (Vulnerable) ---
        {"code": 'cursor.execute("SELECT * FROM users WHERE id=" + user_id)', "vulnerability_type": "sql_injection", "is_vulnerable": 1, "group": "sqli_py_concat"},
        {"code": 'cursor.execute(f"SELECT * FROM users WHERE name=\'{username}\'")', "vulnerability_type": "sql_injection", "is_vulnerable": 1, "group": "sqli_py_fstring"},
        {"code": 'db.execute("SELECT * FROM products WHERE id=%s" % product_id)', "vulnerability_type": "sql_injection", "is_vulnerable": 1, "group": "sqli_py_percent"},
        {"code": 'cursor.execute("DELETE FROM orders WHERE id={}".format(order_id))', "vulnerability_type": "sql_injection", "is_vulnerable": 1, "group": "sqli_py_format"},
        {"code": 'stmt.executeQuery("SELECT * FROM users WHERE username = \'" + username + "\'");', "vulnerability_type": "sql_injection", "is_vulnerable": 1, "group": "sqli_java"},
        {"code": 'db.query(`SELECT * FROM accounts WHERE email = ${req.body.email}`);', "vulnerability_type": "sql_injection", "is_vulnerable": 1, "group": "sqli_js"},
        {"code": 'sprintf(query, "SELECT * FROM users WHERE username = \'%s\'", username);', "vulnerability_type": "sql_injection", "is_vulnerable": 1, "group": "sqli_c"},
        {"code": 'db.Query(fmt.Sprintf("SELECT * FROM items WHERE id=%s", id))', "vulnerability_type": "sql_injection", "is_vulnerable": 1, "group": "sqli_go"},
        {"code": 'User.where("email = \'#{params[:email]}\'")', "vulnerability_type": "sql_injection", "is_vulnerable": 1, "group": "sqli_ruby"},
        {"code": 'mysqli_query($conn, "SELECT * FROM users WHERE id=" . $_GET["id"]);', "vulnerability_type": "sql_injection", "is_vulnerable": 1, "group": "sqli_php"},

        # --- SQL Injection (Safe / Hard Negatives) ---
        {"code": 'cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))', "vulnerability_type": "safe", "is_vulnerable": 0, "group": "sqli_py_param"},
        {"code": 'cursor.execute("SELECT * FROM users WHERE name = %s", (username,))', "vulnerability_type": "safe", "is_vulnerable": 0, "group": "sqli_py_param2"},
        {"code": 'PreparedStatement ps = conn.prepareStatement("SELECT * FROM users WHERE id = ?"); ps.setInt(1, id);', "vulnerability_type": "safe", "is_vulnerable": 0, "group": "sqli_java_safe"},
        {"code": 'db.query("SELECT * FROM accounts WHERE email = $1", [req.body.email]);', "vulnerability_type": "safe", "is_vulnerable": 0, "group": "sqli_js_safe"},
        {"code": 'User.where(email: params[:email])', "vulnerability_type": "safe", "is_vulnerable": 0, "group": "sqli_ruby_safe"},
        {"code": 'db.Query("SELECT * FROM items WHERE id = $1", id)', "vulnerability_type": "safe", "is_vulnerable": 0, "group": "sqli_go_safe"},
        {"code": 'session.query(User).filter(User.id == user_id).first()', "vulnerability_type": "safe", "is_vulnerable": 0, "group": "sqli_orm_safe"},
        {"code": 'task_runner.execute(f"Running nightly job {job_name}")', "vulnerability_type": "safe", "is_vulnerable": 0, "group": "sqli_hardneg_method"},
        {"code": 'LOG_MSG = "SELECT * FROM users WHERE id=" + str(user_id)', "vulnerability_type": "safe", "is_vulnerable": 0, "group": "sqli_hardneg_log"},

        # --- Command Injection (Vulnerable) ---
        {"code": 'os.system("ping " + user_input)', "vulnerability_type": "command_injection", "is_vulnerable": 1, "group": "cmdi_py_sys"},
        {"code": 'os.system(f"echo {user_input}")', "vulnerability_type": "command_injection", "is_vulnerable": 1, "group": "cmdi_py_fstr"},
        {"code": 'subprocess.call("ping " + host, shell=True)', "vulnerability_type": "command_injection", "is_vulnerable": 1, "group": "cmdi_py_subp"},
        {"code": 'subprocess.run(cmd, shell=True)', "vulnerability_type": "command_injection", "is_vulnerable": 1, "group": "cmdi_py_run"},
        {"code": 'eval(user_input)', "vulnerability_type": "command_injection", "is_vulnerable": 1, "group": "cmdi_py_eval"},
        {"code": 'Runtime.getRuntime().exec("ping " + userInput);', "vulnerability_type": "command_injection", "is_vulnerable": 1, "group": "cmdi_java"},
        {"code": 'child_process.exec("ls " + req.query.dir);', "vulnerability_type": "command_injection", "is_vulnerable": 1, "group": "cmdi_js"},
        {"code": 'system(command);', "vulnerability_type": "command_injection", "is_vulnerable": 1, "group": "cmdi_c"},
        {"code": 'FILE* fp = popen(command, "r");', "vulnerability_type": "command_injection", "is_vulnerable": 1, "group": "cmdi_c_popen"},
        {"code": 'shell_exec("grep " . $_GET["term"]);', "vulnerability_type": "command_injection", "is_vulnerable": 1, "group": "cmdi_php"},

        # --- Command Injection (Safe / Hard Negatives) ---
        {"code": 'subprocess.run(["ping", "-c", "1", shlex.quote(host)], shell=False, check=True)', "vulnerability_type": "safe", "is_vulnerable": 0, "group": "cmdi_py_safe"},
        {"code": 'subprocess.call(["ls", "-la", target_dir], shell=False)', "vulnerability_type": "safe", "is_vulnerable": 0, "group": "cmdi_py_list"},
        {"code": 'subprocess.run("echo healthcheck_ok", shell=True, check=True)', "vulnerability_type": "safe", "is_vulnerable": 0, "group": "cmdi_hardneg_const"},
        {"code": 'ast.literal_eval(user_expression)', "vulnerability_type": "safe", "is_vulnerable": 0, "group": "cmdi_py_lit"},
        {"code": 'child_process.execFile("ls", ["-la", safeDir], { shell: false });', "vulnerability_type": "safe", "is_vulnerable": 0, "group": "cmdi_js_safe"},
        {"code": 'new ProcessBuilder("ping", "-c", "1", validatedHost).start();', "vulnerability_type": "safe", "is_vulnerable": 0, "group": "cmdi_java_safe"},
        {"code": 'json.loads(payload)', "vulnerability_type": "safe", "is_vulnerable": 0, "group": "cmdi_json_safe"},
        {"code": 'help_text = "Usage: avoid os.system(user_input) in production"', "vulnerability_type": "safe", "is_vulnerable": 0, "group": "cmdi_hardneg_doc"},

        # --- XSS (Vulnerable) ---
        {"code": 'document.getElementById("output").innerHTML = userInput;', "vulnerability_type": "xss", "is_vulnerable": 1, "group": "xss_js_dom"},
        {"code": 'element.innerHTML = "<div>" + req.query.name + "</div>";', "vulnerability_type": "xss", "is_vulnerable": 1, "group": "xss_js_req"},
        {"code": 'document.write("<p>" + location.search + "</p>");', "vulnerability_type": "xss", "is_vulnerable": 1, "group": "xss_js_write"},
        {"code": 'return "<div>User Bio: " + bio + "</div>";', "vulnerability_type": "xss", "is_vulnerable": 1, "group": "xss_java"},
        {"code": 'echo $_GET["comment"];', "vulnerability_type": "xss", "is_vulnerable": 1, "group": "xss_php"},
        {"code": '<div dangerouslySetInnerHTML={{ __html: userBio }} />', "vulnerability_type": "xss", "is_vulnerable": 1, "group": "xss_react"},
        {"code": 'mark_safe(f"<span>{username}</span>")', "vulnerability_type": "xss", "is_vulnerable": 1, "group": "xss_django"},

        # --- XSS (Safe / Hard Negatives) ---
        {"code": 'document.getElementById("output").textContent = userInput;', "vulnerability_type": "safe", "is_vulnerable": 0, "group": "xss_js_safe"},
        {"code": 'element.innerHTML = DOMPurify.sanitize(userInput);', "vulnerability_type": "safe", "is_vulnerable": 0, "group": "xss_dompurify"},
        {"code": 'echo htmlspecialchars($_GET["comment"], ENT_QUOTES, "UTF-8");', "vulnerability_type": "safe", "is_vulnerable": 0, "group": "xss_php_safe"},
        {"code": 'return "<div>" + html.escape(bio) + "</div>";', "vulnerability_type": "safe", "is_vulnerable": 0, "group": "xss_py_safe"},
        {"code": 'System.out.println("User: " + username);', "vulnerability_type": "safe", "is_vulnerable": 0, "group": "xss_hardneg_stdout"},
        {"code": 'element.innerText = req.query.name;', "vulnerability_type": "safe", "is_vulnerable": 0, "group": "xss_innertext"},

        # --- Path Traversal (Vulnerable) ---
        {"code": 'open("/var/files/" + filename, "r")', "vulnerability_type": "path_traversal", "is_vulnerable": 1, "group": "path_py_concat"},
        {"code": 'file_path = request.args.get("file"); open(file_path)', "vulnerability_type": "path_traversal", "is_vulnerable": 1, "group": "path_py_req"},
        {"code": 'fs.readFile("/uploads/" + req.params.name, cb);', "vulnerability_type": "path_traversal", "is_vulnerable": 1, "group": "path_js"},
        {"code": 'new File("/var/data/" + userFile);', "vulnerability_type": "path_traversal", "is_vulnerable": 1, "group": "path_java"},
        {"code": 'include($_GET["page"]);', "vulnerability_type": "path_traversal", "is_vulnerable": 1, "group": "path_php"},

        # --- Path Traversal (Safe / Hard Negatives) ---
        {"code": 'safe_name = secure_filename(filename); open(os.path.join(BASE_DIR, safe_name))', "vulnerability_type": "safe", "is_vulnerable": 0, "group": "path_py_safe"},
        {"code": 'safe_path = os.path.basename(user_input); open(os.path.join("/var/files", safe_path))', "vulnerability_type": "safe", "is_vulnerable": 0, "group": "path_py_base"},
        {"code": 'const safe = path.basename(req.params.name); fs.readFile(path.join(BASE, safe));', "vulnerability_type": "safe", "is_vulnerable": 0, "group": "path_js_safe"},
        {"code": 'open("/etc/app/default_config.json", "r")', "vulnerability_type": "safe", "is_vulnerable": 0, "group": "path_hardneg_const"},

        # --- Hardcoded Secrets (Vulnerable) ---
        {"code": 'api_key = "sk-1234567890abcdef123456"', "vulnerability_type": "hardcoded_secrets", "is_vulnerable": 1, "group": "sec_openai"},
        {"code": 'admin_password = "super_secret_password_123"', "vulnerability_type": "hardcoded_secrets", "is_vulnerable": 1, "group": "sec_pw"},
        {"code": 'private static final String AWS_KEY = "AKIAIOSFODNN7EXAMPLE";', "vulnerability_type": "hardcoded_secrets", "is_vulnerable": 1, "group": "sec_aws"},
        {"code": '#define DB_PASSWORD "super_secret_db_pass"', "vulnerability_type": "hardcoded_secrets", "is_vulnerable": 1, "group": "sec_cpp"},
        {"code": 'GITHUB_TOKEN = "ghp_aBcDeFgHiJkLmNoPqRsTuVwXyZ123456"', "vulnerability_type": "hardcoded_secrets", "is_vulnerable": 1, "group": "sec_gh"},

        # --- Hardcoded Secrets (Safe / Hard Negatives) ---
        {"code": 'api_key = os.getenv("API_KEY")', "vulnerability_type": "safe", "is_vulnerable": 0, "group": "sec_env"},
        {"code": 'password = os.environ.get("DB_PASSWORD", "")', "vulnerability_type": "safe", "is_vulnerable": 0, "group": "sec_environ"},
        {"code": 'String awsKey = System.getenv("AWS_ACCESS_KEY_ID");', "vulnerability_type": "safe", "is_vulnerable": 0, "group": "sec_java_env"},
        {"code": 'const token = process.env.GITHUB_TOKEN;', "vulnerability_type": "safe", "is_vulnerable": 0, "group": "sec_js_env"},
        {"code": 'password_placeholder = "your_password_here"', "vulnerability_type": "safe", "is_vulnerable": 0, "group": "sec_hardneg_placeholder"},

        # --- Insecure Deserialization, Weak Crypto & Memory (Vulnerable) ---
        {"code": 'data = pickle.loads(request.data)', "vulnerability_type": "insecure_deserialization", "is_vulnerable": 1, "group": "deser_pickle"},
        {"code": 'cfg = yaml.load(user_yaml)', "vulnerability_type": "insecure_deserialization", "is_vulnerable": 1, "group": "deser_yaml"},
        {"code": 'ObjectInputStream ois = new ObjectInputStream(in); ois.readObject();', "vulnerability_type": "insecure_deserialization", "is_vulnerable": 1, "group": "deser_java"},
        {"code": 'digest = hashlib.md5(password.encode()).hexdigest()', "vulnerability_type": "weak_crypto", "is_vulnerable": 1, "group": "crypto_md5"},
        {"code": 'MessageDigest.getInstance("MD5");', "vulnerability_type": "weak_crypto", "is_vulnerable": 1, "group": "crypto_java"},
        {"code": 'strcpy(buffer, user_input);', "vulnerability_type": "buffer_overflow", "is_vulnerable": 1, "group": "mem_strcpy"},
        {"code": 'gets(input_buf);', "vulnerability_type": "buffer_overflow", "is_vulnerable": 1, "group": "mem_gets"},

        # --- Safe Deserialization, Crypto & Memory ---
        {"code": 'cfg = yaml.safe_load(user_yaml)', "vulnerability_type": "safe", "is_vulnerable": 0, "group": "deser_yaml_safe"},
        {"code": 'cfg = yaml.load(user_yaml, Loader=yaml.SafeLoader)', "vulnerability_type": "safe", "is_vulnerable": 0, "group": "deser_yaml_safeloader"},
        {"code": 'data = json.loads(request.data.decode("utf-8"))', "vulnerability_type": "safe", "is_vulnerable": 0, "group": "deser_json_safe"},
        {"code": 'digest = hashlib.sha256(password.encode()).hexdigest()', "vulnerability_type": "safe", "is_vulnerable": 0, "group": "crypto_sha256"},
        {"code": 'MessageDigest.getInstance("SHA-256");', "vulnerability_type": "safe", "is_vulnerable": 0, "group": "crypto_java_safe"},
        {"code": 'strncpy(buffer, user_input, sizeof(buffer) - 1); buffer[sizeof(buffer) - 1] = "\\0";', "vulnerability_type": "safe", "is_vulnerable": 0, "group": "mem_strncpy"},
        {"code": 'fgets(input_buf, sizeof(input_buf), stdin);', "vulnerability_type": "safe", "is_vulnerable": 0, "group": "mem_fgets"},
    ]


def load_external_corpus(dataset_path: str) -> List[Dict[str, Any]]:
    """
    Load an external benchmark/training dataset (JSONL, JSON, or CSV) with
    `code`, `vulnerability_type`, and optional `is_vulnerable` / `group` columns.
    """
    path = Path(dataset_path)
    if not path.exists():
        raise FileNotFoundError(f"Dataset not found: {dataset_path}")

    samples: List[Dict[str, Any]] = []
    suffix = path.suffix.lower()
    if suffix == ".jsonl":
        for line in path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                samples.append(json.loads(line))
    elif suffix == ".json":
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data, list):
            samples = data
    elif suffix == ".csv":
        with open(path, "r", encoding="utf-8", newline="") as handle:
            reader = csv.DictReader(handle)
            for row in reader:
                samples.append(dict(row))
    return samples
