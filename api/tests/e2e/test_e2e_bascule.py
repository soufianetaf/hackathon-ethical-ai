"""Bascule 6 → 8 → 6 bits autour de 20 000 événements/s, et disponibilité pendant le pic.

Le déluge renvoie un même lot de 500 événements, bien formé mais sans travail : il est « reçu », donc compté dans la
fenêtre, sans coûter de préparation au poste client ni remplir les archives verrouillées.
"""

import http.client
import threading
import time
from collections import Counter

import fabrique as f
import pytest
from pile import attendre

pytestmark = pytest.mark.lent

SEUIL = 20_000
DEBIT_VISE = 50_000  # sommet de l'épreuve B


def lot_du_deluge() -> bytes:
    return f.octets(f.fabriquer(nombre=500, bits=(0, 0)), separators=(",", ":"))


def difficulte(pile) -> float:
    return next(valeur for (nom, _), valeur in pile.metriques().items() if nom == "hk_pow_difficulty")


def revenir_au_calme(pile) -> None:
    time.sleep(1.5)
    assert attendre(lambda: difficulte(pile), lambda d: d == 6) == 6


def rafale(pile, nombre: int) -> None:
    """Envoie `nombre` lots du déluge en même temps et attend toutes les réponses."""
    corps = lot_du_deluge()
    codes: list[int] = []
    fils = [threading.Thread(target=lambda: codes.append(pile.envoyer(corps).code)) for _ in range(nombre)]
    for fil in fils:
        fil.start()
    for fil in fils:
        fil.join()
    assert codes == [429] * nombre, f"lots sans travail : codes reçus {dict(Counter(codes))}"


class Deluge:
    """Envoi cadencé par plusieurs fils ; garde l'heure de chaque réponse pour mesurer le débit réellement reçu."""

    def __init__(self, pile, fils: int = 32) -> None:
        self.pile, self.corps = pile, lot_du_deluge()
        self.reponses: list[tuple[float, int]] = []
        self._verrou, self._arret, self._creneau = threading.Lock(), threading.Event(), 0.0
        self._fils = [threading.Thread(target=self._envoyer, daemon=True) for _ in range(fils)]

    def _envoyer(self) -> None:
        connexion = self.pile.connexion()
        while not self._arret.is_set():
            with self._verrou:
                # Sans rattrapage : un retard ne se transforme pas en rafale.
                self._creneau = max(self._creneau, time.monotonic()) + 500 / DEBIT_VISE
                attente = self._creneau - time.monotonic()
            time.sleep(max(0.0, attente))
            try:
                code = self.pile.envoyer(self.corps, connexion=connexion).code
            except (OSError, http.client.HTTPException):
                connexion.close()
                code = 0
            with self._verrou:
                self.reponses.append((time.monotonic(), code))
        connexion.close()

    def __enter__(self):
        for fil in self._fils:
            fil.start()
        return self

    def __exit__(self, *_) -> None:
        self._arret.set()
        for fil in self._fils:
            fil.join(timeout=40)

    def fenetre(self, instant: float) -> int:
        """Événements dont la réponse est arrivée pendant la seconde qui précède `instant`."""
        return 500 * sum(instant - 1 < t <= instant for t, code in self.reponses if code)

    def franchissement(self) -> float | None:
        """Premier instant où plus de 20 000 événements ont reçu leur réponse en moins d'une seconde."""
        instants = sorted(t for t, code in self.reponses if code)
        return next((fin for debut, fin in zip(instants, instants[SEUIL // 500:]) if fin - debut < 1), None)


def test_seuil_inclus(pile):
    """20 000 événements tout compris restent à 6 bits, même reçus dans la même seconde."""
    revenir_au_calme(pile)
    legitime = f.octets(f.fabriquer(nombre=500, bits=(6, 7)))
    rafale(pile, 39)
    assert pile.envoyer(legitime).acceptee, "à 20 000 événements au plus, 6 bits doivent suffire"


def test_seuil_depasse_d_un_evenement(pile):
    """20 001 événements dans la seconde, lot courant compris : 6 ou 7 bits ne suffisent plus."""
    durees = []
    for _ in range(5):
        revenir_au_calme(pile)
        legitime = f.octets(f.fabriquer(nombre=1, bits=(6, 7)))
        debut = time.monotonic()
        rafale(pile, 40)
        reponse = pile.envoyer(legitime)
        durees.append(time.monotonic() - debut)
        if durees[-1] < 0.95:
            assert reponse.code == 429, f"HTTP {reponse.code} alors que 20 001 événements tiennent dans {durees[-1]:.2f} s"
            return
    pytest.skip(f"rafale jamais traitée en moins d'une seconde depuis ce poste (meilleure : {min(durees):.2f} s)")


def test_bascule_pendant_un_pic(pile):
    revenir_au_calme(pile)
    avant = pile.etat()
    faibles = [f.octets(f.fabriquer(nombre=1, bits=(6, 7))) for _ in range(12)]
    solides = [f.octets(f.fabriquer(nombre=1, difficulte=8)) for _ in range(12)]
    difficultes: list[tuple[float, float]] = []
    sante: list[tuple[int, float]] = []
    essais: list[tuple[str, float, float, int]] = []
    fini = threading.Event()

    def sonder_difficulte() -> None:
        while not fini.wait(0.1):
            difficultes.append((difficulte(pile), time.monotonic()))

    def sonder_sante() -> None:
        while not fini.wait(0.2):
            reponse = pile.requete("GET", "/health")
            sante.append((reponse.code, reponse.duree))

    sondes = [threading.Thread(target=s, daemon=True) for s in (sonder_difficulte, sonder_sante)]
    for sonde in sondes:
        sonde.start()
    with Deluge(pile) as deluge:
        time.sleep(3)
        for faible, solide in zip(faibles, solides):
            for nature, corps in (("6 bits", faible), ("8 bits", solide)):
                debut = time.monotonic()
                code = pile.envoyer(corps).code
                essais.append((nature, debut, time.monotonic(), code))
            time.sleep(0.2)
    fin = time.monotonic()
    time.sleep(3)
    fini.set()
    for sonde in sondes:
        sonde.join(timeout=40)

    codes = Counter(code for _, code in deluge.reponses)
    assert set(codes) == {429}, f"lots sans travail : codes reçus {dict(codes)}"
    debit = 500 * len(deluge.reponses) / (fin - deluge.reponses[0][0])
    franchi = deluge.franchissement()
    assert franchi, f"20 000 événements/s jamais atteints (moyenne {debit:.0f}/s) : API ou poste trop lent"

    montee = next((t for valeur, t in difficultes if valeur == 8), None)
    assert montee is not None, "hk_pow_difficulty n'est jamais passée à 8"
    assert montee - franchi < 2, f"bascule à 8 bits en {montee - franchi:.1f} s"
    assert {valeur for valeur, _ in difficultes} == {6, 8}

    assert sante and all(code == 200 for code, _ in sante), f"/health : {Counter(code for code, _ in sante)}"
    assert max(duree for _, duree in sante) < 1, f"/health a mis {max(duree for _, duree in sante):.2f} s pendant le pic"

    refuses = [code for nature, _, _, code in essais if nature == "8 bits" and code not in (200, 202)]
    assert not refuses, f"lots légitimes à 8 bits refusés pendant le pic : {refuses}"
    # Un essai à 6 bits n'est concluant que si le débit mesuré dépassait nettement le seuil avant et après lui.
    concluants = [code for nature, debut, retour, code in essais
                  if nature == "6 bits" and min(deluge.fenetre(debut), deluge.fenetre(retour)) > SEUIL * 1.2]
    assert concluants, f"débit trop irrégulier pour conclure (moyenne {debit:.0f}/s)"
    assert set(concluants) == {429}, f"6 bits pendant le pic : {Counter(concluants)}"

    descente = next((t for valeur, t in difficultes if valeur == 6 and t > fin), None)
    assert descente is not None and descente - fin < 3, "hk_pow_difficulty n'est pas revenue à 6 après le pic"
    pile.exiger_accepte(f.fabriquer(bits=(6, 7)))

    attendus = len(deluge.reponses) + sum(code == 429 for *_, code in essais)
    apres = attendre(pile.etat, lambda e: e.rejections >= avant.rejections + attendus, 20)
    assert apres.rejections == avant.rejections + attendus, "chaque refus du pic doit laisser sa preuve minimale"
