"""HAMIRDA full-window operations console styling."""

APP_CSS = """
Screen { background: #080d12; color: #dce8e8; }
#home { height: 1fr; width: 100%; align: center middle; }
#home-panel { width: 92; max-width: 96%; height: auto; align: center middle; }
#banner { width: 100%; height: 8; content-align: center middle; color: #79d6c4; }
#home-kicker { width: 100%; height: 1; margin-top: 1; color: #6f918d; content-align: center middle; text-style: bold; }
#form { width: 100%; height: auto; margin-top: 2; padding: 1 2; background: #111c24; border: round #315c5b; }
#domain { width: 100%; background: #0c151c; border: none; }
#home-footnote { width: 100%; height: 1; margin-top: 1; color: #57716f; content-align: center middle; }
#results { display: none; width: 100%; height: 1fr; }
#sidebar { width: 29; min-width: 29; height: 1fr; padding: 1; background: #0b141b; border-right: solid #29434a; }
#nav-scroll { height: 1fr; width: 100%; overflow-y: auto; overflow-x: hidden; scrollbar-size-vertical: 1; }
#nav-scroll:focus { border: none; }
#nav-scroll > * { width: 100%; }
#side-brand { dock: top; }
#side-foot { dock: bottom; }
#side-brand { height: 3; padding: 0 1; content-align: left middle; color: #8de0ce; text-style: bold; }
.side-section { height: 1; margin: 2 1 1 1; color: #5e8985; text-style: bold; }
#nav-scroll Button { width: 100%; height: 3; margin: 0 0 1 0; padding: 0 1; text-align: left; background: #101c24; color: #a8bfbe; border: none; }
#nav-scroll Button:hover { background: #1c3538; color: #e9fffa; }
#nav-scroll Button.-primary { background: #21413f; color: #a5f0df; text-style: bold; }
#side-foot { height: 2; padding: 0 1; color: #67817f; }
#content-area { width: 1fr; height: 1fr; }
#result-bar { height: 4; padding: 0 2; background: #101b22; border-bottom: solid #315c5b; }
#result-domain { width: 1fr; height: 4; content-align: left middle; text-style: bold; color: #8de0ce; }
#result-status { width: auto; height: 4; content-align: right middle; color: #8ba5a3; padding-right: 2; }
#back { width: 12; background: #20343b; }
#results-body { height: 1fr; }
#menu { height: 1fr; }
#menu > Tabs { display: none; }
#menu > TabPane { height: 1fr; padding: 1 2; }
#log-panel { height: 12; min-height: 7; border-top: solid #315c5b; background: #0c151c; }
#log-title { height: 1; padding: 0 1; text-style: bold; color: #79d6c4; }
#log { height: 1fr; padding: 0 1; scrollbar-size-vertical: 1; }
TabPane { height: 1fr; }
#dns-stats, #stats, #stats-ports, #stats-reverse, #stats-leaked { height: 1; padding: 0 1; color: #78918f; }
#progress, #progress-ports { height: 1; margin: 0 1; }
#filters, #rev-filters { height: 3; padding: 0 1; }
#filters Button, #rev-filters Button { margin-right: 1; min-width: 8; }
#host-filter { width: 1fr; margin-left: 1; }
#dns-board { height: 1fr; padding: 1; }
#dns-view { width: 100%; height: auto; padding: 1; }
#table, #table-ports, #table-reverse, #table-leaked { height: 1fr; }
#command-board { height: 1fr; padding: 1 2; overflow-y: auto; }
.section-title { height: 1; margin-top: 1; color: #79d6c4; text-style: bold; }
#overview-copy, #usage-note, #mcp-copy, #report-description { height: auto; color: #8ba5a3; margin-bottom: 1; }
#task-table { height: 10; margin-bottom: 1; }
#usage-value { height: 2; padding: 0 1; color: #f0c77a; background: #132128; content-align: left middle; }
#mcp-title { height: 1; margin-top: 1; color: #9cebd9; text-style: bold; }
#stop-task { width: 22; margin-bottom: 1; background: #512c32; color: #ffd5d5; }
#report-status { margin-top: 2; color: #9cebd9; }
#export-report { width: 32; margin-top: 2; }
"""
