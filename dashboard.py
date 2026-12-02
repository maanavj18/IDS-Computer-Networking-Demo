import tkinter as tk
from tkinter import ttk

from replay import Observation, Replay, SCENARIOS


BACKGROUND = "#edf2f7"
WHITE = "#ffffff"
INK = "#17283b"
MUTED = "#4a6076"
BLUE = "#075fa9"
PLAY_INTERVAL_MS = 1000


class Dashboard:
    def __init__(self, root: tk.Tk):
        self.root = root
        self.replay = Replay(SCENARIOS[0])
        self.alerts: list[Observation] = []
        self.timer_id = None
        self.playing = False

        root.title("Network IDS Replay")
        root.geometry("1120x740")
        root.minsize(930, 640)
        root.configure(background=BACKGROUND)
        root.columnconfigure(0, weight=1)
        root.rowconfigure(2, weight=1)
        root.protocol("WM_DELETE_WINDOW", self._close)

        self._configure_styles()
        self._build_header()
        self._build_controls()
        self._build_panels()
        self._render()

    def _configure_styles(self) -> None:
        style = ttk.Style(self.root)
        style.theme_use("clam")
        style.configure("TFrame", background=BACKGROUND)
        style.configure("Panel.TFrame", background=WHITE, borderwidth=1, relief="solid")
        style.configure("TLabel", background=BACKGROUND, foreground=INK, font=("Segoe UI", 10))
        style.configure("Panel.TLabel", background=WHITE, foreground=INK)
        style.configure("Section.TLabel", background=WHITE, foreground=INK, font=("Segoe UI", 13, "bold"))
        style.configure("Hint.TLabel", background=WHITE, foreground=MUTED)
        style.configure("Count.TLabel", background=WHITE, foreground=BLUE, font=("Segoe UI", 19, "bold"))
        style.configure("TButton", font=("Segoe UI", 10), padding=(12, 7))
        style.configure("Play.TButton", background=BLUE, foreground=WHITE, bordercolor=BLUE)
        style.map(
            "Play.TButton",
            background=[("disabled", "#dfe7ef"), ("active", "#064b85")],
            foreground=[("disabled", MUTED)],
        )
        style.configure("TCombobox", padding=5)
        style.configure("Treeview", rowheight=28, background=WHITE, foreground=INK, font=("Segoe UI", 10))
        style.configure("Treeview.Heading", background="#e7eef6", foreground=INK, padding=4)
        style.map("Treeview", background=[("selected", BLUE)], foreground=[("selected", WHITE)])
        style.configure("Horizontal.TProgressbar", background=BLUE, troughcolor="#e7eef6", thickness=10)

    def _build_header(self) -> None:
        header = tk.Frame(self.root, background=INK, padx=22, pady=16)
        header.grid(row=0, column=0, sticky="ew")
        tk.Label(
            header, text="Network IDS Replay", background=INK, foreground=WHITE,
            font=("Segoe UI", 22, "bold"),
        ).pack(anchor="w")
        tk.Label(
            header, text="Replay fictional events and inspect the evidence behind each alert.",
            background=INK, foreground="#c1d4e6", font=("Segoe UI", 10),
        ).pack(anchor="w")

    def _build_controls(self) -> None:
        toolbar = ttk.Frame(self.root, padding=(18, 13))
        toolbar.grid(row=1, column=0, sticky="ew")
        ttk.Label(toolbar, text="Scenario").pack(side="left", padx=(0, 6))
        self.scenario_picker = ttk.Combobox(
            toolbar, values=[scenario.name for scenario in SCENARIOS],
            state="readonly", width=19, font=("Segoe UI", 10),
        )
        self.scenario_picker.current(0)
        self.scenario_picker.pack(side="left", padx=(0, 14))
        self.scenario_picker.bind("<<ComboboxSelected>>", self._select_scenario)

        self.play_button = ttk.Button(toolbar, text="Play", command=self.play, style="Play.TButton")
        self.pause_button = ttk.Button(toolbar, text="Pause", command=self.pause)
        self.step_button = ttk.Button(toolbar, text="Step", command=self.step)
        reset_button = ttk.Button(toolbar, text="Reset", command=self.reset)
        for button in (self.play_button, self.pause_button, self.step_button, reset_button):
            button.pack(side="left", padx=(0, 6))

        self.status = ttk.Label(toolbar, anchor="e")
        self.status.pack(side="right", fill="x", expand=True)

    def _build_panels(self) -> None:
        content = ttk.Frame(self.root, padding=(18, 0, 18, 16))
        content.grid(row=2, column=0, sticky="nsew")
        content.columnconfigure(0, weight=3, minsize=500)
        content.columnconfigure(1, weight=2, minsize=350)
        content.rowconfigure(0, weight=3)
        content.rowconfigure(1, weight=2)

        log = self._panel(content, "Event log", 0, 0)
        self.event_table = self._table(log, (
            ("Time", 60), ("Source", 90), ("Destination", 105),
            ("Event", 130), ("Rule count", 81),
        ))
        self.event_table.tag_configure("alert", background="#fff0cf", foreground="#634200")

        queue = self._panel(content, "Alerts", 1, 0)
        self.alert_total = ttk.Label(queue, style="Hint.TLabel")
        self.alert_total.pack(anchor="w", pady=(0, 6))
        self.alert_table = self._table(queue, (
            ("Time", 60), ("Rule", 150), ("Source", 90), ("Destination", 100),
        ), selectable=True)
        self.alert_table.bind("<<TreeviewSelect>>", self._show_selected_alert)

        window = self._panel(content, "Rolling rule window", 0, 1)
        self.rule_label = ttk.Label(window, style="Hint.TLabel")
        self.rule_label.pack(anchor="w")
        self.count_label = ttk.Label(window, style="Count.TLabel")
        self.count_label.pack(anchor="w", pady=(3, 2))
        self.progress = ttk.Progressbar(window, mode="determinate")
        self.progress.pack(fill="x", pady=(0, 7))
        self.window_label = ttk.Label(window, style="Hint.TLabel")
        self.window_label.pack(anchor="w", pady=(0, 6))
        self.window_table = self._table(window, (("Seen at", 74), ("Counted evidence", 172)))

        details = self._panel(content, "Alert details", 1, 1)
        self.alert_details = tk.Text(
            details, wrap="word", width=28, height=5, background=WHITE,
            foreground=INK, font=("Segoe UI", 10), relief="flat", borderwidth=0,
            highlightthickness=0, padx=0, pady=0, cursor="arrow",
        )
        scroll = ttk.Scrollbar(details, orient="vertical", command=self.alert_details.yview)
        self.alert_details.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        self.alert_details.pack(side="left", fill="both", expand=True)
        self._show_selected_alert()

    @staticmethod
    def _panel(parent: ttk.Frame, title: str, row: int, column: int) -> ttk.Frame:
        panel = ttk.Frame(parent, padding=12, style="Panel.TFrame")
        panel.grid(row=row, column=column, sticky="nsew", padx=(0, 10) if column == 0 else 0,
                   pady=(0, 10) if row == 0 else 0)
        ttk.Label(panel, text=title, style="Section.TLabel").pack(anchor="w", pady=(0, 6))
        return panel

    @staticmethod
    def _table(parent: ttk.Frame, columns: tuple, selectable: bool = False) -> ttk.Treeview:
        names = [name for name, _ in columns]
        table = ttk.Treeview(
            parent, columns=names, show="headings", height=3,
            selectmode="browse" if selectable else "none",
        )
        for name, width in columns:
            table.heading(name, text=name, anchor="w")
            table.column(name, width=width, minwidth=width, stretch=True, anchor="w")
        scroll = ttk.Scrollbar(parent, orient="vertical", command=table.yview)
        table.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        table.pack(side="left", fill="both", expand=True)
        return table

    def _select_scenario(self, _event: tk.Event) -> None:
        self._stop_timer()
        self.replay = Replay(SCENARIOS[self.scenario_picker.current()])
        self._clear_tables()

    def _clear_tables(self) -> None:
        self.alerts.clear()
        for table in (self.event_table, self.alert_table):
            table.delete(*table.get_children())
        self._show_selected_alert()
        self._render()

    def reset(self) -> None:
        self._stop_timer()
        self.replay.reset()
        self._clear_tables()

    def play(self) -> None:
        if self.playing or self.replay.next_event is None:
            return
        self.playing = True
        if self.replay.timestamp < 0:
            self._tick()
        else:
            self.timer_id = self.root.after(PLAY_INTERVAL_MS, self._tick)
            self._render()

    def pause(self) -> None:
        self._stop_timer()
        self._render()

    def step(self) -> None:
        self._stop_timer()
        observation = self.replay.step()
        if observation is not None:
            self._show_event(observation)
        self._render()

    def _stop_timer(self) -> None:
        self.playing = False
        if self.timer_id is not None:
            self.root.after_cancel(self.timer_id)
            self.timer_id = None

    def _tick(self) -> None:
        self.timer_id = None
        for observation in self.replay.tick():
            self._show_event(observation)
        if self.replay.next_event is None:
            self.playing = False
        if self.playing:
            self.timer_id = self.root.after(PLAY_INTERVAL_MS, self._tick)
        self._render()

    def _show_event(self, observation: Observation) -> None:
        event = observation.event
        scenario = self.replay.scenario
        values = (f"{event.timestamp:02d}s", event.source, event.destination,
                  scenario.describe(event.value), len(observation.evidence))
        event_id = self.event_table.insert(
            "", "end", values=values, tags=("alert",) if observation.alert else (),
        )
        self.event_table.see(event_id)
        if observation.alert:
            alert_id = str(len(self.alerts))
            self.alerts.append(observation)
            self.alert_table.insert(
                "", "end", iid=alert_id,
                values=(f"{event.timestamp:02d}s", scenario.rule, event.source, event.destination),
            )
            self.alert_table.selection_set(alert_id)
            self.alert_table.see(alert_id)
            self._show_selected_alert()

    def _show_selected_alert(self, _event=None) -> None:
        selection = self.alert_table.selection()
        if selection:
            alert = self.alerts[int(selection[0])]
            event = alert.event
            scenario = self.replay.scenario
            evidence = "\n".join(f"{item.timestamp:02d}s  {item.detail}" for item in alert.evidence)
            message = (
                f"{scenario.rule} at t={event.timestamp:02d}s\n"
                f"{event.source} → {event.destination}\n"
                f"{len(alert.evidence)} {scenario.measure} within "
                f"{self.replay.detector.window_seconds} seconds.\n\n"
                f"Evidence at the time of the alert\n{evidence}"
            )
        else:
            message = "Select an alert to inspect its evidence."
        self.alert_details.configure(state="normal")
        self.alert_details.delete("1.0", "end")
        self.alert_details.insert("1.0", message)
        self.alert_details.configure(state="disabled")

    def _render(self) -> None:
        replay = self.replay
        next_event = replay.next_event
        if next_event is None:
            state = "Complete"
        elif self.playing:
            state = "Playing"
        elif replay.timestamp < 0:
            state = "Ready"
        else:
            state = "Paused"
        clock = f"t={replay.timestamp:02d}s" if replay.timestamp >= 0 else "t=--"
        self.status.configure(text=f"{state}   ·   {clock}   ·   {len(replay.observations)}/{len(replay.events)} events")
        self.play_button.configure(state="disabled" if self.playing or next_event is None else "normal")
        self.pause_button.configure(state="normal" if self.playing else "disabled")
        self.step_button.configure(state="disabled" if self.playing or next_event is None else "normal")

        window = replay.active_window()
        limit = replay.detector.threshold
        seconds = replay.detector.window_seconds
        self.alert_total.configure(text=f"{len(self.alerts)} {'alert' if len(self.alerts) == 1 else 'alerts'}")
        self.rule_label.configure(text=f"{replay.scenario.rule} · {seconds}-second window")
        self.count_label.configure(text=f"{len(window)} / {limit} {replay.scenario.measure}")
        self.progress.configure(maximum=limit, value=min(len(window), limit))
        pair = "Tracking begins with the first event"
        if replay.observations:
            event = replay.observations[-1].event
            start = max(0, replay.timestamp - seconds)
            pair = f"{event.source} → {event.destination}  ·  {start:02d}–{replay.timestamp:02d}s"
        self.window_label.configure(text=pair)
        self.window_table.delete(*self.window_table.get_children())
        for item in window:
            self.window_table.insert("", "end", values=(f"{item.timestamp:02d}s", item.detail))

    def _close(self) -> None:
        self._stop_timer()
        self.root.destroy()


if __name__ == "__main__":
    root = tk.Tk()
    Dashboard(root)
    root.mainloop()
