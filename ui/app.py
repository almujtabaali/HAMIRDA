"""Main recon dashboard.

Lookup order (one phase at a time):
  1. DNS
  2. Reverse IP
  3. Leaked login URLs
  4. Ports
  5. Subdomains
"""

from __future__ import annotations

import asyncio
from pathlib import Path
from datetime import datetime, timezone
import html
import re

from rich.text import Text
from ui.format import linkify
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, ScrollableContainer, Vertical
from textual.widgets import (
	Button,
	DataTable,
	Footer,
	Input,
	ProgressBar,
	RichLog,
	Static,
	TabbedContent,
	TabPane,
)
from textual.worker import Worker, WorkerState

from models import HostCache, HostResult, LeakedUrlHit, PortHit, ReverseIpHit
from tools.ports import COMMON_PORTS
from ui.phases import DnsPhase, HostsPhase, LeakedPhase, PortsPhase, ReversePhase
from ui.styles import APP_CSS
from ui.workspace import DomainWorkspace, PortDetail
from utils import normalize_domain

BANNER = Text("""██╗  ██╗ █████╗ ███╗   ███╗██╗██████╗ ██████╗  █████╗
██║  ██║██╔══██╗████╗ ████║██║██╔══██╗██╔══██╗██╔══██╗
███████║███████║██╔████╔██║██║██████╔╝██║  ██║███████║
██╔══██║██╔══██║██║╚██╔╝██║██║██╔══██╗██║  ██║██╔══██║
██║  ██║██║  ██║██║ ╚═╝ ██║██║██║  ██║██████╔╝██║  ██║
╚═╝  ╚═╝╚═╝  ╚═╝╚═╝     ╚═╝╚═╝╚═╝  ╚═╝╚═════╝ ╚═╝  ╚═╝""", style="bold #79d6c4")
LOG_MAX_LINES = 800
MISC_LOG_INTERVAL = 0.08


class ReconApp(App, DnsPhase, ReversePhase, LeakedPhase, PortsPhase, HostsPhase):
	"""Domain recon TUI. Phases live in ui.phases.*."""

	TITLE = "HAMIRDA"
	CSS = APP_CSS
	BINDINGS = [
		Binding("ctrl+q", "quit", "Quit", priority=True),
		Binding("ctrl+c", "ignore", show=False, priority=True),
		Binding("escape", "back", "Back", show=False),
		Binding("a", "bucket('all')", "All", show=False),
		Binding("2", "bucket('2')", "2xx", show=False),
		Binding("3", "bucket('3')", "3xx", show=False),
		Binding("4", "bucket('4')", "4xx", show=False),
		Binding("5", "bucket('5')", "5xx", show=False),
		Binding("d", "bucket('down')", "Down", show=False),
		Binding("slash", "focus_filter", "Filter", show=False),
		Binding("enter", "open_row", "Open", show=False),
	]

	def __init__(self, domain: str = "") -> None:
		super().__init__()
		self.initial_domain = domain
		self.results: list[HostResult] = []
		self._status_counts = {"2": 0, "3": 0, "4": 0, "5": 0, "down": 0}
		self.total = 0
		self.bucket = "all"
		self.host_query = ""
		self._worker: Worker | None = None
		self._domain = ""
		self._dns_status = ""
		self._sub_status = ""
		self._port_status = ""
		self._port_hits: dict[str, PortHit] = {}
		self._port_log_at = 0.0
		self._host_log_at = 0.0
		self._host_ui_at = 0.0
		self._misc_log_at = 0.0
		self._pending_host_rows: list[HostResult] = []
		self._pending_host_logs: list[tuple[str, str]] = []
		self.host_cache = HostCache()
		self._dns_ips: list[str] = []
		self._reverse_hits: list[ReverseIpHit] = []
		self._rev_bucket = "all"
		self._rev_checked: set[str] = set()
		self._rev_status = ""
		self._leaked_hits: list[LeakedUrlHit] = []
		self._leak_status = ""
		self._dns_done = asyncio.Event()
		self._sub_done = asyncio.Event()
		self._task_started = None
		self._network_start = None
		self._task_rows: dict[str, str] = {}

	def compose(self) -> ComposeResult:
		with Vertical(id="home"):
			with Vertical(id="home-panel"):
				yield Static(BANNER, id="banner")
				
				with Vertical(id="form"):
					yield Static("RECONNAISSANCE WORKSPACE  /  AUTHORIZED ASSETS ONLY", id="home-kicker")
					yield Input(placeholder="https://example.com  ·  press Enter to initialize", id="domain")
					yield Static("DNS  ·  HOST DISCOVERY  ·  PORT INTELLIGENCE  ·  WEB SURFACE", id="home-footnote")
		with Horizontal(id="results"):
			with Vertical(id="sidebar"):
				yield Static("HAMIRDA", id="side-brand")
				with ScrollableContainer(id="nav-scroll"):
					yield Static("SCOPE CONTROL", classes="side-section")
					yield Button("01  Command", id="nav-overview")
					yield Button("02  Resolver", id="nav-dns")
					yield Button("03  Host Atlas", id="nav-subdomain")
					yield Button("04  Exposure", id="nav-ports")
					yield Button("05  Neighbors", id="nav-reverse")
					yield Button("06  Credential Surface", id="nav-leaked")
					yield Button("07  Reports", id="nav-reports")
					yield Static("RESEARCH SESSION", classes="side-section")
				yield Static("Authorized assets only", id="side-foot")
			with Vertical(id="content-area"):
				with Horizontal(id="result-bar"):
					yield Static("", id="result-domain")
					yield Static("", id="result-status")
					yield Button("Back", id="back")
				with Vertical(id="results-body"):
					with TabbedContent(initial="overview", id="menu"):
						with TabPane("Command", id="overview"):
							with Vertical(id="command-board"):
								yield Static("OPERATION OVERVIEW", classes="section-title")
								yield Static("Select a section to inspect collected intelligence. Use Enter on a host to open its workspace.", id="overview-copy")
								yield Static("TASK MANAGER", classes="section-title")
								yield DataTable(id="task-table")
								yield Button("Stop active run", id="stop-task", variant="error")
								yield Static("DATA TRANSFER", classes="section-title")
								yield Static("Network counters are system-wide deltas while this scope is running; other applications may contribute.", id="usage-note")
								yield Static("RX  0 B     TX  0 B", id="usage-value")
								yield Static("MCP BRIDGE  ·  OpenCode", id="mcp-title")
								yield Static("Run: python hamirda_mcp.py  |  See opencode.jsonc for client configuration", id="mcp-copy")
						with TabPane("Resolver", id="dns"):
							yield Static("", id="dns-stats")
							with ScrollableContainer(id="dns-board"):
								yield Static("", id="dns-view")
						with TabPane("Host Atlas", id="subdomain"):
							yield Static("", id="stats")
							yield ProgressBar(id="progress", total=1, show_eta=False)
							with Horizontal(id="filters"):
								yield Button("All", id="f-all")
								yield Button("2xx", id="f-2")
								yield Button("3xx", id="f-3")
								yield Button("4xx", id="f-4")
								yield Button("5xx", id="f-5")
								yield Button("Down", id="f-down")
								yield Input(placeholder="Filter hosts", id="host-filter")
							yield DataTable(id="table")
						with TabPane("Exposure", id="ports"):
							yield Static("Shodan-style scan of the looked-up domain", id="stats-ports")
							yield ProgressBar(id="progress-ports", total=len(COMMON_PORTS), show_eta=False)
							yield DataTable(id="table-ports")
						with TabPane("Neighbors", id="reverse"):
							yield Static("Hurricane Electric reverse IP / cert hostnames", id="stats-reverse")
							with Horizontal(id="rev-filters"):
								yield Button("All", id="rf-all")
								yield Button("2xx", id="rf-2")
								yield Button("3xx", id="rf-3")
								yield Button("4xx", id="rf-4")
								yield Button("5xx", id="rf-5")
								yield Button("Down", id="rf-down")
							yield DataTable(id="table-reverse")
						with TabPane("Credential Surface", id="leaked"):
							yield Static("Hudson Rock leaked login / credential URLs", id="stats-leaked")
							yield DataTable(id="table-leaked")
						with TabPane("Reports", id="reports"):
							yield Static("SESSION REPORT", classes="section-title")
							yield Static("Generate a portable HTML report from the current scope results.", id="report-description")
							yield Button("Generate HTML report", id="export-report", variant="primary")
							yield Static("No report generated yet.", id="report-status")
				with Vertical(id="log-panel"):
						yield Static("LOG", id="log-title")
						yield RichLog(id="log", max_lines=LOG_MAX_LINES, markup=True, highlight=False)
		yield Footer()

	def on_mount(self) -> None:
		table = self.query_one("#table", DataTable)
		table.add_column("Status", width=8)
		table.add_column("Host")
		table.add_column("IP", width=18)
		table.add_column("Cloudflare", width=10)
		table.cursor_type = "row"
		table.zebra_stripes = True

		ports = self.query_one("#table-ports", DataTable)
		ports.add_column("Port", width=8)
		ports.add_column("IP", width=18)
		ports.add_column("Service", width=12)
		ports.add_column("Banner")
		ports.cursor_type = "row"
		ports.zebra_stripes = True
		self.query_one("#progress-ports", ProgressBar).update(total=len(COMMON_PORTS), progress=0)

		reverse = self.query_one("#table-reverse", DataTable)
		reverse.add_column("Status", key="status", width=8)
		reverse.add_column("Host", key="host")
		reverse.add_column("IP", key="ip", width=18)
		reverse.add_column("Cloudflare", key="cf", width=10)
		reverse.cursor_type = "row"
		reverse.zebra_stripes = True

		leaked = self.query_one("#table-leaked", DataTable)
		leaked.add_column("Type", width=10)
		leaked.add_column("Count", width=7)
		leaked.add_column("URL")
		leaked.cursor_type = None
		leaked.zebra_stripes = True

		task_table = self.query_one("#task-table", DataTable)
		task_table.add_column("Phase")
		task_table.add_column("State")
		task_table.zebra_stripes = True
		self._set_bucket("all")
		self._set_rev_bucket("all")
		self._show_home()
		self.query_one("#nav-overview", Button).variant = "primary"
		if self.initial_domain:
			self.query_one("#domain", Input).value = self.initial_domain
		self.query_one("#domain", Input).focus()

	def on_button_pressed(self, event: Button.Pressed) -> None:
		button_id = event.button.id or ""
		if button_id == "back":
			self._show_home()
		elif button_id.startswith("nav-"):
			destination = button_id[4:]
			self.query_one(TabbedContent).active = destination
			for nav_button in self.query("#sidebar Button"):
				nav_button.variant = "primary" if nav_button.id == button_id else "default"
		elif button_id == "export-report":
			self._export_html_report()
		elif button_id == "stop-task":
			if self._worker is not None and self._worker.is_running:
				self._worker.cancel()
				self._log("active scope run cancelled by operator", "yellow")
				self.notify("Active run cancellation requested", severity="warning")
		elif button_id.startswith("rf-"):
			self._set_rev_bucket(button_id[3:])
		elif button_id.startswith("f-"):
			self._set_bucket(button_id[2:])

	def on_input_submitted(self, event: Input.Submitted) -> None:
		if event.input.id == "domain":
			self._lookup()

	def on_input_changed(self, event: Input.Changed) -> None:
		if event.input.id == "host-filter":
			self.host_query = event.value.strip().lower()
			self._rebuild_table()

	def on_worker_state_changed(self, event: Worker.StateChanged) -> None:
		if not self.is_running:
			return
		if event.state == WorkerState.ERROR and event.worker.error is not None:
			self.notify(str(event.worker.error), severity="error", timeout=8)

	def on_tabbed_content_tab_activated(self, event: TabbedContent.TabActivated) -> None:
		if event.pane.id == "subdomain":
			self._rebuild_table()

	def action_ignore(self) -> None:
		return

	def action_back(self) -> None:
		if self.query_one("#home").display:
			return
		self._show_home()

	def action_bucket(self, bucket: str) -> None:
		if self.query_one("#home").display:
			return
		active = self.query_one(TabbedContent).active
		if active == "subdomain":
			self._set_bucket(bucket)
		elif active == "reverse":
			self._set_rev_bucket(bucket)

	def action_focus_filter(self) -> None:
		if self.query_one("#home").display:
			return
		if self.query_one(TabbedContent).active != "subdomain":
			return
		self.query_one("#host-filter", Input).focus()

	def action_open_row(self) -> None:
		if self.query_one("#home").display:
			return
		active = self.query_one(TabbedContent).active
		if active == "subdomain":
			table = self.query_one("#table", DataTable)
			if table.row_count == 0:
				return
			row = table.cursor_row
			if row is None or row < 0:
				return
			try:
				host = str(table.get_row_at(row)[1])
			except Exception:
				return
			if host:
				self.push_screen(DomainWorkspace(host, cache=self.host_cache))
		elif active == "ports":
			self._open_port_row(self.query_one("#table-ports", DataTable))
		elif active == "reverse":
			table = self.query_one("#table-reverse", DataTable)
			if table.row_count == 0:
				return
			row = table.cursor_row
			if row is None or row < 0:
				return
			try:
				host = str(table.get_row_at(row)[1])
			except Exception:
				return
			if host:
				self.push_screen(DomainWorkspace(host, cache=self.host_cache))

	def on_data_table_row_selected(self, event: DataTable.RowSelected) -> None:
		if event.data_table.id == "table":
			try:
				host = str(event.data_table.get_row_at(event.cursor_row)[1])
			except Exception:
				return
			if host:
				self.push_screen(DomainWorkspace(host, cache=self.host_cache))
		elif event.data_table.id == "table-ports":
			self._open_port_row(event.data_table, event)
		elif event.data_table.id == "table-reverse":
			try:
				host = str(event.data_table.get_row_at(event.cursor_row)[1])
			except Exception:
				return
			if host:
				self.push_screen(DomainWorkspace(host, cache=self.host_cache))

	def _open_port_row(
		self,
		table: DataTable,
		event: DataTable.RowSelected | None = None,
	) -> None:
		hit: PortHit | None = None
		if event is not None and event.row_key:
			hit = self._port_hits.get(str(event.row_key.value))
		if hit is None and table.row_count:
			row = event.cursor_row if event is not None else table.cursor_row
			if row is None or row < 0:
				return
			try:
				row_key = table.coordinate_to_cell_key((row, 0)).row_key
				hit = self._port_hits.get(str(row_key.value))
			except Exception:
				return
		if hit is not None:
			self.push_screen(PortDetail(hit))

	def _show_home(self) -> None:
		self.query_one("#home").display = True
		self.query_one("#results").display = False
		self.query_one("#domain", Input).focus()

	def _show_results(self) -> None:
		self.query_one("#home").display = False
		self.query_one("#results").display = True

	def _domain_value(self) -> str:
		field = self.query_one("#domain", Input)
		domain = normalize_domain(field.value)
		if domain and domain != field.value.strip():
			field.value = domain
		return domain

	def _clear_log(self) -> None:
		self.query_one("#log", RichLog).clear()
		self._port_log_at = 0.0
		self._host_log_at = 0.0
		self._host_ui_at = 0.0
		self._misc_log_at = 0.0
		self._pending_host_rows = []
		self._pending_host_logs = []

	def _log(self, message: str, style: str = "dim") -> None:
		if not self.is_running:
			return
		self.query_one("#log", RichLog).write(linkify(message, style))

	def _log_throttled(self, message: str, style: str = "dim") -> None:
		now = asyncio.get_running_loop().time()
		if now - self._misc_log_at < MISC_LOG_INTERVAL:
			return
		self._misc_log_at = now
		self._log(message, style)

	def _lookup(self) -> None:
		domain = self._domain_value()
		if not domain:
			self.notify("Enter a valid domain or URL", severity="warning")
			return
		
		self._domain = domain
		self.query_one("#result-domain", Static).update(domain)
		self._task_started = datetime.now(timezone.utc)
		try:
			import psutil
			self._network_start = psutil.net_io_counters()
		except Exception:
			self._network_start = None
		self._task_rows = {name: "queued" for name in ("DNS", "Reverse IP", "Leaked URLs", "Port Intelligence", "Host Discovery")}
		self._refresh_task_manager()
		self._dns_status = "dns…"
		self._sub_status = "hosts…"
		self._port_status = "ports…"
		self._rev_status = "reverse…"
		self._leak_status = "leaked…"
		self._dns_ips = []
		self._reverse_hits = []
		self._rev_checked = set()
		self._set_rev_bucket("all")
		self._leaked_hits = []
		self._dns_done = asyncio.Event()
		self._sub_done = asyncio.Event()
		self._task_started = None
		self._network_start = None
		self._task_rows: dict[str, str] = {}
		self._clear_log()
		self._log("lookup " + domain, "bold")
		self._refresh_status()
		self._show_results()
		self.query_one("#table-reverse", DataTable).clear()
		self.query_one("#stats-reverse", Static).update("Waiting for DNS IPs…")
		self.query_one("#table-leaked", DataTable).clear()
		self.query_one("#stats-leaked", Static).update("Fetching leaked URLs…")
		self._worker = self.run_worker(
			self._run_lookup(domain),
			name="lookup",
			group="lookup",
			exclusive=True,
			exit_on_error=False,
		)

	async def _run_lookup(self, domain: str) -> None:
		# One phase at a time so the UI/log stay responsive under high
		# per-phase concurrency (dns → reverse → leaked → ports → hosts).
		for step in (
			self._run_dns(domain),
			self._run_reverse_ip(domain),
			self._run_leaked_urls(domain),
			self._run_ports(domain),
			self._run(domain),
		):
			try:
				await step
			except asyncio.CancelledError:
				raise
			except Exception as exc:
				if self.is_running:
					self.notify(str(exc), severity="error", timeout=8)

	def _export_html_report(self) -> None:
		"""Export current-scope observations as a standalone HTML report."""
		if not self._domain:
			self.notify("Run a scope lookup before exporting a report", severity="warning")
			return
		def esc(value: object) -> str:
			return html.escape(str(value))
		generated = datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S %Z")
		dns_text = str(self.query_one("#dns-view", Static).renderable or "No DNS data captured")
		host_rows = "".join(f"<tr><td>{esc(x.host)}</td><td>{esc(x.status or 'unknown')}</td><td>{esc(x.ip or '-')}</td><td>{'Yes' if x.cloudflare else 'No'}</td></tr>" for x in self.results)
		port_rows = "".join(f"<tr><td>{esc(x.host)}</td><td>{esc(x.ip or '-')}</td><td>{x.port}</td><td>{esc(x.service or '-')}</td><td>{esc(x.banner or '-')}</td></tr>" for x in self._port_hits.values())
		reverse_rows = "".join(f"<tr><td>{esc(x.ip)}</td><td>{esc(x.host)}</td><td>{esc(x.status or 'unknown')}</td></tr>" for x in self._reverse_hits)
		leaked_rows = "".join(f"<tr><td>{esc(x.kind)}</td><td>{x.occurrence}</td><td><a href='{esc(x.url)}'>{esc(x.url)}</a></td></tr>" for x in self._leaked_hits)
		def table(headers: str, rows: str, span: int) -> str:
			return f"<table><tr>{headers}</tr>{rows or f'<tr><td colspan=\"{span}\">No data captured</td></tr>'}</table>"
		sections = [
			("DNS intelligence", f"<pre>{esc(dns_text)}</pre>"),
			("Discovered hosts", table("<th>Host</th><th>HTTP</th><th>IP</th><th>CDN</th>", host_rows, 4)),
			("Open ports", table("<th>Host</th><th>IP</th><th>Port</th><th>Service</th><th>Banner</th>", port_rows, 5)),
			("Related hosts", table("<th>IP</th><th>Host</th><th>HTTP</th>", reverse_rows, 3)),
			("Credential exposure references", table("<th>Type</th><th>Occurrences</th><th>URL</th>", leaked_rows, 3)),
		]
		body = "\n".join(f"<section><h2>{title}</h2>{content}</section>" for title, content in sections)
		doc = f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>HAMIRDA report - {esc(self._domain)}</title><style>
body{{margin:0;padding:32px;background:#091119;color:#e5eeee;font:15px/1.6 system-ui,sans-serif}}
main{{max-width:1100px;margin:auto}}header,section{{padding:22px;margin-bottom:18px;background:#12212b;border:1px solid #29434a;border-radius:12px}}
h1,h2{{color:#79d6c4}}.meta,footer{{color:#91a7ad}}table{{width:100%;border-collapse:collapse;display:block;overflow-x:auto}}
th,td{{padding:9px;text-align:left;border-bottom:1px solid #29434a;white-space:nowrap}}pre{{white-space:pre-wrap;overflow-wrap:anywhere}}a{{color:#79d6c4}}</style></head><body><main>
<header><h1>HAMIRDA</h1><div class="meta">ATTACK SURFACE INTELLIGENCE REPORT</div>
<p><b>Scope:</b> {esc(self._domain)}<br><b>Generated:</b> {esc(generated)}</p>
<p>Session observations; validate findings before action.</p></header>{body}<footer>HAMIRDA · Authorized assessments only · Generated locally</footer></main></body></html>"""
		directory = Path.home() / ".local" / "share" / "hamirda" / "reports"
		directory.mkdir(parents=True, exist_ok=True)
		safe = re.sub(r"[^a-zA-Z0-9.-]+", "_", self._domain)
		path = directory / f"{safe}-{datetime.now():%Y%m%d-%H%M%S}.html"
		path.write_text(doc, encoding="utf-8")
		self.query_one("#report-status", Static).update(f"Saved: {path}")
		self.notify(f"HTML report saved: {path}", timeout=8)
		self._log(f"report exported · {path}", "cyan")

	def _refresh_status(self) -> None:
		if not self.is_running:
			return
		parts = [
			part
			for part in (
				self._dns_status,
				self._sub_status,
				self._port_status,
				self._rev_status,
				self._leak_status,
			)
			if part
		]
		self.query_one("#result-status", Static).update("   ·   ".join(parts))
		self._refresh_task_manager()

	def _refresh_task_manager(self) -> None:
		if not self.is_running or not self.query_one("#results").display:
			return
		mapping = {
			"DNS": self._dns_status,
			"Reverse IP": self._rev_status,
			"Leaked URLs": self._leak_status,
			"Port Intelligence": self._port_status,
			"Host Discovery": self._sub_status,
		}
		table = self.query_one("#task-table", DataTable)
		table.clear()
		for phase, state in mapping.items():
			table.add_row(phase, state or "waiting")
		try:
			import psutil
			current = psutil.net_io_counters()
			if self._network_start:
				rx = max(0, current.bytes_recv - self._network_start.bytes_recv)
				tx = max(0, current.bytes_sent - self._network_start.bytes_sent)
				self.query_one("#usage-value", Static).update(f"RX  {self._format_bytes(rx)}     TX  {self._format_bytes(tx)}")
		except Exception:
			self.query_one("#usage-value", Static).update("RX/TX counters unavailable (install psutil)")

	@staticmethod
	def _format_bytes(value: int) -> str:
		amount = float(value)
		for unit in ("B", "KB", "MB", "GB"):
			if amount < 1024 or unit == "GB":
				return f"{amount:.1f} {unit}"
			amount /= 1024

