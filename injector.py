import os
import platform
import socket
import uuid
import hashlib
import re
import requests
import json
from datetime import datetime
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.prompt import Prompt
from rich import box

console = Console()
USERS_FILE = "users.json"
LOGIN_LOG = "login_activity.log"

def banner():
    clear_screen()
    console.print(
        Panel(
            "[bold yellow] 🔥 Payload Generator + SSH Config + Host Checker[/bold yellow]\n"
            "[white]Buat payload HTTP Injector dengan validasi host dan template SSH config otomatis.[/white]",
            title="[bold red] Ninja Toolkit [/bold red]",
            box=box.DOUBLE,
            padding=(1, 2),
            border_style="bright_magenta",
        )
    )

def clear_screen():
    os.system("cls" if os.name == "nt" else "clear")
    
# --------- Auth System -----------

def load_users():
    if not os.path.isfile(USERS_FILE):
        return {}
    with open(USERS_FILE, "r") as f:
        return json.load(f)

def save_users(users):
    with open(USERS_FILE, "w") as f:
        json.dump(users, f, indent=4)

def hash_password(pwd):
    return hashlib.sha256(pwd.encode()).hexdigest()

def ensure_admin_exists():
    users = load_users()
    if "admin" not in users:
        console.print("[bold red]No admin account found. Please create an admin account.[/bold red]")
        while True:
            pwd = Prompt.ask("Create admin password", password=True)
            pwd2 = Prompt.ask("Confirm admin password", password=True)
            if pwd == pwd2 and pwd.strip():
                users["admin"] = {"password": hash_password(pwd), "role": "admin"}
                save_users(users)
                console.print("[green]Admin account created successfully![/green]")
                break
            else:
                console.print("[red]Passwords do not match or empty. Try again.[/red]")

def log_login(username):
    with open(LOGIN_LOG, "a") as f:
        f.write(f"{datetime.now().isoformat()} - {username} logged in\n")

def login():
    users = load_users()
    banner()
    console.rule("[bold cyan]Login[/bold cyan]")
    username = Prompt.ask("Username")
    password = Prompt.ask("Password", password=True)
    hashed = hash_password(password)
    if username in users and users[username]["password"] == hashed:
        log_login(username)
        role = users[username]["role"]
        console.print(f"[green]Welcome, {username}! Role: {role}[/green]")
        return username, role
    else:
        console.print("[red]Invalid username or password[/red]")
        return None, None

def register_user():
    users = load_users()
    banner()
    console.rule("[bold green]Register New User[/bold green]")
    while True:
        new_user = Prompt.ask("New username")
        if new_user in users:
            console.print("[red]User already exists. Try another.[/red]")
        else:
            break
    while True:
        pwd = Prompt.ask("Password", password=True)
        pwd2 = Prompt.ask("Confirm password", password=True)
        if pwd == pwd2 and pwd.strip():
            break
        else:
            console.print("[red]Passwords do not match or empty. Try again.[/red]")
    role = Prompt.ask("Role (user/admin)", choices=["user","admin"], default="user")
    users[new_user] = {"password": hash_password(pwd), "role": role}
    save_users(users)
    console.print(f"[green]User {new_user} registered successfully as {role}![/green]")
    console.input("Press Enter to continue...")

# --------- Tools -----------

# 1. Create HTTP Injector Payload
def create_http_payload():
    banner()
    console.rule("[bold green]Create HTTP Injector Payload[/bold green]")

    host = Prompt.ask("Host")
    method = Prompt.ask("Method", choices=["GET", "POST"], default="GET")
    path = Prompt.ask("Path", default="/")
    connection = Prompt.ask("Connection", default="keep-alive")
    user_agent = Prompt.ask("User-Agent", default="Mozilla/5.0 (X11; Linux x86_64)")
    accept = Prompt.ask("Accept", default="*/*")
    accept_encoding = Prompt.ask("Accept-Encoding", default="gzip, deflate")
    accept_language = Prompt.ask("Accept-Language", default="en-US,en;q=0.9")
    cache_control = Prompt.ask("Cache-Control", default="no-cache")
    pragma = Prompt.ask("Pragma", default="no-cache")

    payload_lines = [
        f"{method} {path} HTTP/1.1",
        f"Host: {host}",
        f"Connection: {connection}",
        f"User-Agent: {user_agent}",
        f"Accept: {accept}",
        f"Accept-Encoding: {accept_encoding}",
        f"Accept-Language: {accept_language}",
        f"Cache-Control: {cache_control}",
        f"Pragma: {pragma}",
    ]
    payload = "\n".join(payload_lines)
    console.print(Panel(payload, title="Generated HTTP Injector Payload", box=box.ROUNDED))
    console.input("Press Enter to return to menu...")

# 2. Device Fingerprint (simplified)
def device_fingerprint():
    banner()
    console.rule("[bold blue]Device Fingerprint[/bold blue]")
    info = {
        "OS": platform.system(),
        "OS Version": platform.version(),
        "Architecture": platform.machine(),
        "Processor": platform.processor(),
        "Hostname": socket.gethostname(),
        "Local IP": socket.gethostbyname(socket.gethostname()),
        "UUID": str(uuid.uuid1()),
    }
    table = Table(title="System Info", box=box.ROUNDED)
    table.add_column("Parameter", style="cyan")
    table.add_column("Value", style="white")
    for k,v in info.items():
        table.add_row(k, v)
    console.print(table)
    console.input("Press Enter to return to menu...")

# 3. Port Scanner (basic)
def port_scanner():
    banner()
    console.rule("[bold blue]Port Scanner[/bold blue]")
    target = Prompt.ask("Target IP or Hostname")
    start_port = int(Prompt.ask("Start port", default="1"))
    end_port = int(Prompt.ask("End port", default="1024"))
    open_ports = []
    console.print(f"Scanning {target} ports {start_port} to {end_port} ...")
    for port in range(start_port, end_port+1):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(0.3)
            result = sock.connect_ex((target, port))
            if result == 0:
                open_ports.append(port)
    if open_ports:
        console.print(f"[green]Open ports:[/green] {', '.join(map(str, open_ports))}")
    else:
        console.print("[yellow]No open ports found in range.[/yellow]")
    console.input("Press Enter to return to menu...")

# 4. Whois Lookup
def whois_lookup():
    import whois
    banner()
    console.rule("[bold blue]Whois Lookup[/bold blue]")
    domain = Prompt.ask("Domain")
    try:
        w = whois.whois(domain)
        console.print(Panel(str(w), title=f"Whois info for {domain}", box=box.ROUNDED))
    except Exception as e:
        console.print(f"[red]Whois lookup failed: {e}[/red]")
    console.input("Press Enter to return to menu...")

# 5. HTTP Headers Viewer
def http_headers():
    banner()
    console.rule("[bold blue]HTTP Headers Viewer[/bold blue]")
    url = Prompt.ask("URL (include http/https)")
    try:
        resp = requests.head(url, timeout=5)
        headers = "\n".join(f"{k}: {v}" for k,v in resp.headers.items())
        console.print(Panel(headers, title=f"Headers for {url}", box=box.ROUNDED))
    except Exception as e:
        console.print(f"[red]Failed to get headers: {e}[/red]")
    console.input("Press Enter to return to menu...")

# 6. DNS Resolver
def dns_resolver():
    banner()
    console.rule("[bold blue]DNS Resolver[/bold blue]")
    domain = Prompt.ask("Enter domain")
    try:
        ips = socket.gethostbyname_ex(domain)[2]
        ips_str = "\n".join(ips)
        console.print(Panel(f"[bold green]Resolved IPs:[/bold green]\n{ips_str}", title=f"DNS lookup for {domain}", box=box.ROUNDED))
    except Exception as e:
        console.print(f"[red]DNS resolution failed: {e}[/red]")
    console.input("Press Enter to return to menu...")

# 7. Create SSH Config with active dates
def create_ssh_config():
    banner()
    console.rule("[bold green]Create SSH Config with Active Dates[/bold green]")

    host_alias = Prompt.ask("Host alias (e.g. myserver)")
    hostname = Prompt.ask("Hostname or IP (e.g. 192.168.1.1)")
    port = Prompt.ask("Port", default="22")
    user = Prompt.ask("User", default="root")
    identity_file = Prompt.ask("Identity file path (optional)", default="")

    date_format = "%Y-%m-%d"
    while True:
        start_date = Prompt.ask(f"Active from (YYYY-MM-DD)", default=datetime.today().strftime(date_format))
        try:
            datetime.strptime(start_date, date_format)
            break
        except ValueError:
            console.print("[red]Format tanggal salah. Harus YYYY-MM-DD[/red]")
    while True:
        end_date = Prompt.ask(f"Active until (YYYY-MM-DD)")
        try:
            dt_end = datetime.strptime(end_date, date_format)
            dt_start = datetime.strptime(start_date, date_format)
            if dt_end < dt_start:
                console.print("[red]Tanggal akhir harus setelah tanggal mulai[/red]")
            else:
                break
        except ValueError:
            console.print("[red]Format tanggal salah. Harus YYYY-MM-DD[/red]")

    lines = [
        f"# SSH Config for {host_alias}",
        f"# Active from: {start_date}",
        f"# Active until: {end_date}",
        "",
        f"Host {host_alias}",
        f"    HostName {hostname}",
        f"    Port {port}",
        f"    User {user}",
    ]
    if identity_file.strip():
        lines.append(f"    IdentityFile {identity_file.strip()}")

    ssh_config = "\n".join(lines)
    console.print(Panel(ssh_config, title="Generated SSH Config with Active Dates", box=box.ROUNDED))
    console.input("Press Enter to return to menu...")

# --------- Main Menu -----------

def main_menu(username, role):
    while True:
        banner()
        console.rule(f"[bold green]Ninja Toolkit - Logged in as: {username} ({role})[/bold green]")
        menu_table = Table(title="Main Menu", box=box.ROUNDED)
        menu_table.add_column("Option", justify="center")
        menu_table.add_column("Description")

        menu_table.add_row("1", "Create HTTP Injector Payload")
        menu_table.add_row("2", "Device Fingerprint")
        menu_table.add_row("3", "Port Scanner")
        menu_table.add_row("4", "Whois Lookup")
        menu_table.add_row("5", "HTTP Headers Viewer")
        menu_table.add_row("6", "DNS Resolver")
        menu_table.add_row("7", "Register New User (admin only)")
        menu_table.add_row("8", "Create SSH Config with Active Dates")
        menu_table.add_row("0", "Logout / Exit")

        console.print(menu_table)
        choice = Prompt.ask("Choose option", choices=[str(i) for i in range(9)])

        if choice == "0":
            console.print("[yellow]Logging out... Bye![/yellow]")
            break
        elif choice == "1":
            create_http_payload()
        elif choice == "2":
            device_fingerprint()
        elif choice == "3":
            port_scanner()
        elif choice == "4":
            whois_lookup()
        elif choice == "5":
            http_headers()
        elif choice == "6":
            dns_resolver()
        elif choice == "7":
            if role != "admin":
                console.print("[red]Only admin can register new users![/red]")
                console.input("Press Enter to continue...")
            else:
                register_user()
        elif choice == "8":
            create_ssh_config()
        else:
            console.print("[red]Invalid choice[/red]")
            console.input("Press Enter to continue...")

# --------- Main Program Loop -----------

def main():
    ensure_admin_exists()
    while True:
        user, role = login()
        if user:
            main_menu(user, role)

if __name__ == "__main__":
    banner()
    main()
