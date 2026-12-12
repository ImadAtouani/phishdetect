"""Application de bureau (Tkinter) : python -m phishdetect.app

L'analyse se fait pendant la frappe, sans réseau et sans jamais ouvrir l'adresse. Seul le bouton
« Vérifier l'âge du domaine » contacte le registre du domaine (RDAP), avec le nom de domaine seul.
"""

from __future__ import annotations

import queue
import sys
import threading
import tkinter as tk
from pathlib import Path

from .analyzer import Report, analyze
from .display import safe
from .url import InvalidURL

BACKGROUND, CARD, FIELD = "#0f172a", "#1e293b", "#334155"
TEXT, MUTED, ACCENT = "#f1f5f9", "#a3b1c6", "#0d9488"
RED, ORANGE, GREEN = "#f87171", "#fb923c", "#34d399"
LEVEL_COLORS = {"dangereux": RED, "suspect": ORANGE, "pas d'indice fort": GREEN}
FONT = "Segoe UI" if sys.platform == "win32" else "TkDefaultFont"
ICON = Path(__file__).parent / "assets" / "icon.png"

WIDTH = 760           # largeur du contenu, à l'échelle 100 %
MAX_FINDINGS = 8      # indices détaillés à l'écran
POLL_MS = 100
# Adresse qui déclenche le plus d'indices : sert à fixer la hauteur de la fenêtre
WORST_CASE = ("http://paypal.com@secure-login-paypal-account.verify-update.xyz:8080/login?next=https://x.tk/"
              + "a" * 40)
HINT = "Collez une adresse reçue par e-mail ou SMS. Elle n'est jamais ouverte."
CAVEAT = "L'absence d'indice ne garantit pas qu'un lien est sûr."


def sentence(text: str) -> str:
    """Majuscule initiale, sans toucher au reste (str.capitalize écrirait « paypal »)."""
    return text[:1].upper() + text[1:]


def finding_marker(weight: int) -> str:
    return "●" if weight >= 35 else "◐" if weight >= 20 else "○" if weight > 0 else "✓"


class App:
    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.scale = root.winfo_fpixels("1i") / 96
        self.answers: queue.Queue[tuple[int, Report | str]] = queue.Queue()
        self.request_id = 0  # change à chaque frappe : une réponse en retard est ignorée
        self.url = tk.StringVar(root)

        root.title("PhishDetect")
        root.configure(bg=BACKGROUND, padx=self.px(24), pady=self.px(20))
        try:
            self.icon = tk.PhotoImage(file=ICON)  # garder une référence, sinon l'image disparaît
            root.iconphoto(True, self.icon)
        except tk.TclError:
            pass
        self._build()
        self.url.trace_add("write", lambda *_: self.on_change())
        self.on_change()
        self.entry.focus_set()

    def px(self, size: float) -> int:
        return round(size * self.scale)

    # --- Construction de la fenêtre ---------------------------------------------------

    def _label(self, parent: tk.Misc, text: str = "", size: int = 10, color: str = TEXT, bold: bool = False,
               **options) -> tk.Label:
        return tk.Label(parent, text=text, bg=parent["bg"], fg=color, anchor="w", justify="left",
                        font=(FONT, size, "bold" if bold else "normal"), **options)

    def _button(self, parent: tk.Misc, text: str, command, color: str, **options) -> tk.Button:
        return tk.Button(parent, text=text, command=command, bg=color, fg=TEXT, activebackground=FIELD,
                         activeforeground=TEXT, disabledforeground=MUTED, relief="flat", bd=0,
                         font=(FONT, 10, "bold"), cursor="hand2", padx=self.px(14), pady=self.px(7),
                         **options)

    def _build(self) -> None:
        self._label(self.root, "PhishDetect", size=20, bold=True).pack(fill="x")
        self._label(self.root, HINT, color=MUTED).pack(fill="x")

        row = tk.Frame(self.root, bg=BACKGROUND)
        row.pack(fill="x", pady=(self.px(16), 0))
        self.clear = self._button(row, "Effacer", lambda: self.url.set(""), FIELD)
        self.clear.pack(side="right", fill="y", padx=(self.px(8), 0))
        self.entry = tk.Entry(row, textvariable=self.url, font=(FONT, 12), bg=FIELD, fg=TEXT,
                              insertbackground=TEXT, relief="flat", bd=self.px(8))
        self.entry.pack(side="left", fill="x", expand=True)

        head = tk.Frame(self.root, bg=BACKGROUND)
        head.pack(fill="x", pady=(self.px(14), self.px(6)))
        self.level = self._label(head, size=14, bold=True)
        self.level.pack(side="left")
        self.score = self._label(head, size=11, color=MUTED)
        self.score.pack(side="right")
        self.gauge = tk.Canvas(self.root, width=self.px(WIDTH), height=self.px(12), bg=FIELD,
                               highlightthickness=0)
        self.gauge.pack(fill="x")
        self.bar = self.gauge.create_rectangle(0, 0, 0, self.px(12), width=0)

        card = tk.Frame(self.root, bg=CARD, padx=self.px(16), pady=self.px(12))
        card.pack(fill="x", pady=(self.px(12), 0))
        self.domain = self._label(card, size=11, bold=True, wraplength=self.px(WIDTH - 32))
        self.domain.pack(fill="x")
        title = self._label(card, "INDICES", size=9, color=MUTED, bold=True)
        title.pack(fill="x", pady=(self.px(10), self.px(4)))
        self.findings = self._label(card, wraplength=self.px(WIDTH - 32))
        self.findings.pack(fill="x")
        self.findings_card = card

        bottom = tk.Frame(self.root, bg=BACKGROUND)
        bottom.pack(fill="x", pady=(self.px(12), 0))
        self.check = self._button(bottom, "Vérifier l'âge du domaine", self.check_age, ACCENT)
        self.check.pack(side="right")
        self.status = self._label(bottom, color=MUTED, wraplength=self.px(WIDTH - 260))
        self.status.pack(side="left", fill="x")
        self._fit_findings()

    def _fit_findings(self) -> None:
        """Hauteur de la carte des indices mesurée sur le pire cas : la fenêtre ne bouge plus
        pendant la frappe, quelle que soit la taille du texte sur le système."""
        self.show(analyze(WORST_CASE))
        self.root.update_idletasks()
        self.findings_card.configure(height=self.findings_card.winfo_reqheight())
        self.findings_card.pack_propagate(False)

    # --- Réactions --------------------------------------------------------------------

    def on_change(self) -> None:
        self.request_id += 1  # l'âge vérifié concernait l'ancienne adresse
        text = self.url.get().strip()
        if not text:
            self.show(None)
            self.status.configure(text="Rien n'est envoyé tant que vous ne cliquez pas.", fg=MUTED)
            self.check.configure(state="disabled", bg=FIELD)
            return
        try:
            report = analyze(text)
        except InvalidURL as exc:
            self.show(None, error=str(exc))
            self.status.configure(text="Seules les adresses web (http et https) sont analysées.", fg=MUTED)
            self.check.configure(state="disabled", bg=FIELD)
            return
        self.show(report)
        domain = safe(report.url.registered_domain)
        self.status.configure(text=f"Envoie seulement « {domain} » à son registre.", fg=MUTED)
        self.check.configure(state="disabled" if report.url.is_ip else "normal",
                             bg=FIELD if report.url.is_ip else ACCENT)

    def show(self, report: Report | None, error: str = "") -> None:
        if report is None:
            self.level.configure(text="Adresse invalide" if error else "Collez une adresse",
                                 fg=RED if error else MUTED)
            self.score.configure(text="")
            self.gauge.coords(self.bar, 0, 0, 0, self.px(12))
            self.domain.configure(text=safe(sentence(error)) if error else "—", fg=TEXT)
            self.findings.configure(text="—")
            return
        color = LEVEL_COLORS[report.level]
        official = next((f for f in report.findings if f.code == "official"), None)
        title = sentence(official.message) if official and report.score < 30 else sentence(report.level)
        self.level.configure(text=title, fg=color)
        self.score.configure(text=f"{report.score}/100")
        width = max(self.gauge.winfo_width(), self.px(WIDTH))
        self.gauge.coords(self.bar, 0, 0, width * max(report.score, 3) / 100, self.px(12))
        self.gauge.itemconfigure(self.bar, fill=color)
        url = report.url
        domain = url.host if url.host == url.host_unicode else f"{url.host_unicode}   ({url.host})"
        self.domain.configure(text=f"Site visité : {safe(domain)}")
        findings = sorted(report.findings, key=lambda f: f.code != "official")  # le domaine officiel d'abord
        lines = [f"{finding_marker(f.weight)}  {safe(f.message)}" for f in findings[:MAX_FINDINGS]]
        if len(report.findings) > MAX_FINDINGS:
            lines.append(f"…  et {len(report.findings) - MAX_FINDINGS} de plus")
        if not any(f.weight for f in report.findings):
            lines.append(CAVEAT)
        self.findings.configure(text="\n".join(lines))

    def check_age(self) -> None:
        """Interroge le registre dans un thread, pour ne pas figer la fenêtre."""
        self.check.configure(state="disabled", bg=FIELD)
        self.status.configure(text="Vérification en cours...", fg=MUTED)
        args = (self.request_id, self.url.get().strip())
        threading.Thread(target=self._fetch, args=args, daemon=True).start()
        self.root.after(POLL_MS, self._poll, self.request_id)

    def _fetch(self, request_id: int, text: str) -> None:
        # Tkinter n'est pas prévu pour plusieurs threads : le résultat passe par une file
        try:
            self.answers.put((request_id, analyze(text, check_domain_age=True)))
        except Exception as exc:  # toute erreur doit revenir à l'écran, pas figer le bouton
            self.answers.put((request_id, str(exc)))

    def _poll(self, request_id: int) -> None:
        if request_id != self.request_id:
            return  # l'adresse a changé entre-temps
        try:
            answered_id, answer = self.answers.get_nowait()
        except queue.Empty:
            self.root.after(POLL_MS, self._poll, request_id)
            return
        if answered_id != request_id:
            self.root.after(0, self._poll, request_id)
            return
        if isinstance(answer, str):
            self.status.configure(text=f"Vérification impossible : {safe(answer)}", fg=RED)
            self.check.configure(state="normal", bg=ACCENT)
            return
        self.show(answer)
        age = next((f for f in answer.findings if f.code.endswith("domain") or f.code in
                    ("unregistered", "age-unknown")), None)
        self.status.configure(text=safe(sentence(age.message)) if age else "Âge vérifié.",
                              fg=RED if age and age.weight else MUTED)


def main() -> None:
    if sys.platform == "win32":  # sans cela, la fenêtre est floue sur un écran à plus de 100 %
        import ctypes

        try:
            ctypes.windll.shcore.SetProcessDpiAwareness(1)
        except (AttributeError, OSError):
            pass
    root = tk.Tk()
    App(root)
    root.resizable(False, False)
    root.eval("tk::PlaceWindow . center")
    root.mainloop()


if __name__ == "__main__":
    main()
