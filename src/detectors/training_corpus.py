"""Curated, balanced training corpus with vulnerable and patched/safe code pairs."""

from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Dict, List


def get_balanced_training_corpus() -> List[Dict[str, str]]:
    """
    Return a balanced corpus containing both vulnerable patterns and their
    patched/benign counterparts across multiple languages so ML models learn
    sanitization & parameterization boundaries rather than keyword presence alone.
    """
    return [
        # --- SQL Injection (Vulnerable) ---
        {"code": 'cursor.execute("SELECT * FROM users WHERE id=" + user_id)', "vulnerability_type": "sql_injection", "is_vulnerable": 1},
        {"code": 'cursor.execute(f"SELECT * FROM users WHERE name=\'{username}\'")', "vulnerability_type": "sql_injection", "is_vulnerable": 1},
        {"code": 'db.execute("SELECT * FROM products WHERE id=%s" % product_id)', "vulnerability_type": "sql_injection", "is_vulnerable": 1},
        {"code": 'cursor.execute("DELETE FROM orders WHERE id={}".format(order_id))', "vulnerability_type": "sql_injection", "is_vulnerable": 1},
        {"code": 'stmt.executeQuery("SELECT * FROM users WHERE username = \'" + username + "\'");', "vulnerability_type": "sql_injection", "is_vulnerable": 1},
        {"code": 'db.query(`SELECT * FROM accounts WHERE email = ${req.body.email}`);', "vulnerability_type": "sql_injection", "is_vulnerable": 1},
        {"code": 'sprintf(query, "SELECT * FROM users WHERE username = \'%s\'", username);', "vulnerability_type": "sql_injection", "is_vulnerable": 1},
        {"code": 'db.Query(fmt.Sprintf("SELECT * FROM items WHERE id=%s", id))', "vulnerability_type": "sql_injection", "is_vulnerable": 1},
        {"code": 'User.where("email = \'#{params[:email]}\'")', "vulnerability_type": "sql_injection", "is_vulnerable": 1},
        {"code": 'mysqli_query($conn, "SELECT * FROM users WHERE id=" . $_GET["id"]);', "vulnerability_type": "sql_injection", "is_vulnerable": 1},

        # --- SQL Injection (Safe / Patched) ---
        {"code": 'cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))', "vulnerability_type": "safe", "is_vulnerable": 0},
        {"code": 'cursor.execute("SELECT * FROM users WHERE name = %s", (username,))', "vulnerability_type": "safe", "is_vulnerable": 0},
        {"code": 'PreparedStatement ps = conn.prepareStatement("SELECT * FROM users WHERE id = ?"); ps.setInt(1, id);', "vulnerability_type": "safe", "is_vulnerable": 0},
        {"code": 'db.query("SELECT * FROM accounts WHERE email = $1", [req.body.email]);', "vulnerability_type": "safe", "is_vulnerable": 0},
        {"code": 'User.where(email: params[:email])', "vulnerability_type": "safe", "is_vulnerable": 0},
        {"code": 'db.Query("SELECT * FROM items WHERE id = $1", id)', "vulnerability_type": "safe", "is_vulnerable": 0},
        {"code": 'session.query(User).filter(User.id == user_id).first()', "vulnerability_type": "safe", "is_vulnerable": 0},

        # --- Command Injection (Vulnerable) ---
        {"code": 'os.system("ping " + user_input)', "vulnerability_type": "command_injection", "is_vulnerable": 1},
        {"code": 'os.system(f"echo {user_input}")', "vulnerability_type": "command_injection", "is_vulnerable": 1},
        {"code": 'subprocess.call("ping " + host, shell=True)', "vulnerability_type": "command_injection", "is_vulnerable": 1},
        {"code": 'subprocess.run(cmd, shell=True)', "vulnerability_type": "command_injection", "is_vulnerable": 1},
        {"code": 'eval(user_input)', "vulnerability_type": "command_injection", "is_vulnerable": 1},
        {"code": 'Runtime.getRuntime().exec("ping " + userInput);', "vulnerability_type": "command_injection", "is_vulnerable": 1},
        {"code": 'child_process.exec("ls " + req.query.dir);', "vulnerability_type": "command_injection", "is_vulnerable": 1},
        {"code": 'system(command);', "vulnerability_type": "command_injection", "is_vulnerable": 1},
        {"code": 'FILE* fp = popen(command, "r");', "vulnerability_type": "command_injection", "is_vulnerable": 1},
        {"code": 'shell_exec("grep " . $_GET["term"]);', "vulnerability_type": "command_injection", "is_vulnerable": 1},

        # --- Command Injection (Safe / Patched) ---
        {"code": 'subprocess.run(["ping", "-c", "1", shlex.quote(host)], shell=False, check=True)', "vulnerability_type": "safe", "is_vulnerable": 0},
        {"code": 'subprocess.call(["ls", "-la", target_dir], shell=False)', "vulnerability_type": "safe", "is_vulnerable": 0},
        {"code": 'ast.literal_eval(user_expression)', "vulnerability_type": "safe", "is_vulnerable": 0},
        {"code": 'child_process.execFile("ls", ["-la", safeDir], { shell: false });', "vulnerability_type": "safe", "is_vulnerable": 0},
        {"code": 'new ProcessBuilder("ping", "-c", "1", validatedHost).start();', "vulnerability_type": "safe", "is_vulnerable": 0},
        {"code": 'json.loads(payload)', "vulnerability_type": "safe", "is_vulnerable": 0},

        # --- XSS (Vulnerable) ---
        {"code": 'document.getElementById("output").innerHTML = userInput;', "vulnerability_type": "xss", "is_vulnerable": 1},
        {"code": 'element.innerHTML = "<div>" + req.query.name + "</div>";', "vulnerability_type": "xss", "is_vulnerable": 1},
        {"code": 'document.write("<p>" + location.search + "</p>");', "vulnerability_type": "xss", "is_vulnerable": 1},
        {"code": 'return "<div>User Bio: " + bio + "</div>";', "vulnerability_type": "xss", "is_vulnerable": 1},
        {"code": 'echo $_GET["comment"];', "vulnerability_type": "xss", "is_vulnerable": 1},
        {"code": '<div dangerouslySetInnerHTML={{ __html: userBio }} />', "vulnerability_type": "xss", "is_vulnerable": 1},
        {"code": 'mark_safe(f"<span>{username}</span>")', "vulnerability_type": "xss", "is_vulnerable": 1},

        # --- XSS (Safe / Patched) ---
        {"code": 'document.getElementById("output").textContent = userInput;', "vulnerability_type": "safe", "is_vulnerable": 0},
        {"code": 'element.innerHTML = DOMPurify.sanitize(userInput);', "vulnerability_type": "safe", "is_vulnerable": 0},
        {"code": 'echo htmlspecialchars($_GET["comment"], ENT_QUOTES, "UTF-8");', "vulnerability_type": "safe", "is_vulnerable": 0},
        {"code": 'return "<div>" + html.escape(bio) + "</div>";', "vulnerability_type": "safe", "is_vulnerable": 0},
        {"code": 'element.innerText = req.query.name;', "vulnerability_type": "safe", "is_vulnerable": 0},

        # --- Path Traversal (Vulnerable) ---
        {"code": 'open("/var/files/" + filename, "r")', "vulnerability_type": "path_traversal", "is_vulnerable": 1},
        {"code": 'file_path = request.args.get("file"); open(file_path)', "vulnerability_type": "path_traversal", "is_vulnerable": 1},
        {"code": 'fs.readFile("/uploads/" + req.params.name, cb);', "vulnerability_type": "path_traversal", "is_vulnerable": 1},
        {"code": 'new File("/var/data/" + userFile);', "vulnerability_type": "path_traversal", "is_vulnerable": 1},
        {"code": 'include($_GET["page"]);', "vulnerability_type": "path_traversal", "is_vulnerable": 1},

        # --- Path Traversal (Safe / Patched) ---
        {"code": 'safe_name = secure_filename(filename); open(os.path.join(BASE_DIR, safe_name))', "vulnerability_type": "safe", "is_vulnerable": 0},
        {"code": 'safe_path = os.path.basename(user_input); open(os.path.join("/var/files", safe_path))', "vulnerability_type": "safe", "is_vulnerable": 0},
        {"code": 'const safe = path.basename(req.params.name); fs.readFile(path.join(BASE, safe));', "vulnerability_type": "safe", "is_vulnerable": 0},

        # --- Hardcoded Secrets (Vulnerable) ---
        {"code": 'api_key = "sk-1234567890abcdef123456"', "vulnerability_type": "hardcoded_secrets", "is_vulnerable": 1},
        {"code": 'admin_password = "super_secret_password_123"', "vulnerability_type": "hardcoded_secrets", "is_vulnerable": 1},
        {"code": 'private static final String AWS_KEY = "AKIAiosFODNN7EXAMPLE";', "vulnerability_type": "hardcoded_secrets", "is_vulnerable": 1},
        {"code": '#define DB_PASSWORD "super_secret_db_pass"', "vulnerability_type": "hardcoded_secrets", "is_vulnerable": 1},
        {"code": 'GITHUB_TOKEN = "ghp_aBcDeFgHiJkLmNoPqRsTuVwXyZ123456"', "vulnerability_type": "hardcoded_secrets", "is_vulnerable": 1},

        # --- Hardcoded Secrets (Safe / Patched) ---
        {"code": 'api_key = os.getenv("API_KEY")', "vulnerability_type": "safe", "is_vulnerable": 0},
        {"code": 'password = os.environ.get("DB_PASSWORD", "")', "vulnerability_type": "safe", "is_vulnerable": 0},
        {"code": 'String awsKey = System.getenv("AWS_ACCESS_KEY_ID");', "vulnerability_type": "safe", "is_vulnerable": 0},
        {"code": 'const token = process.env.GITHUB_TOKEN;', "vulnerability_type": "safe", "is_vulnerable": 0},

        # --- Insecure Deserialization & Weak Crypto (Vulnerable) ---
        {"code": 'data = pickle.loads(request.data)', "vulnerability_type": "insecure_deserialization", "is_vulnerable": 1},
        {"code": 'cfg = yaml.load(user_yaml)', "vulnerability_type": "insecure_deserialization", "is_vulnerable": 1},
        {"code": 'ObjectInputStream ois = new ObjectInputStream(in); ois.readObject();', "vulnerability_type": "insecure_deserialization", "is_vulnerable": 1},
        {"code": 'digest = hashlib.md5(password.encode()).hexdigest()', "vulnerability_type": "weak_crypto", "is_vulnerable": 1},
        {"code": 'MessageDigest.getInstance("MD5");', "vulnerability_type": "weak_crypto", "is_vulnerable": 1},
        {"code": 'strcpy(buffer, user_input);', "vulnerability_type": "buffer_overflow", "is_vulnerable": 1},
        {"code": 'gets(input_buf);', "vulnerability_type": "buffer_overflow", "is_vulnerable": 1},

        # --- Insecure Deserialization & Weak Crypto (Safe / Patched) ---
        {"code": 'cfg = yaml.safe_load(user_yaml)', "vulnerability_type": "safe", "is_vulnerable": 0},
        {"code": 'data = json.loads(request.data.decode("utf-8"))', "vulnerability_type": "safe", "is_vulnerable": 0},
        {"code": 'digest = hashlib.sha256(password.encode()).hexdigest()', "vulnerability_type": "safe", "is_vulnerable": 0},
        {"code": 'MessageDigest.getInstance("SHA-256");', "vulnerability_type": "safe", "is_vulnerable": 0},
        {"code": 'strncpy(buffer, user_input, sizeof(buffer) - 1); buffer[sizeof(buffer) - 1] = "\\0";', "vulnerability_type": "safe", "is_vulnerable": 0},
        {"code": 'fgets(input_buf, sizeof(input_buf), stdin);', "vulnerability_type": "safe", "is_vulnerable": 0},
    ]


def load_external_corpus(dataset_path: str) -> List[Dict[str, str]]:
    """
    Load an external benchmark/training dataset (JSONL, JSON, or CSV) with
    `code`, `vulnerability_type`, and optional `is_vulnerable` columns.
    """
    path = Path(dataset_path)
    if not path.exists():
        raise FileNotFoundError(f"Dataset not found: {dataset_path}")

    samples: List[Dict[str, str]] = []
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
