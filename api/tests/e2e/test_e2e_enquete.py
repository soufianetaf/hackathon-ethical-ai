"""Un sujet aléatoire exclusivement créé par ce test pour vérifier son effacement."""

import secrets

import fabrique as f
from pile import attendre

CHECK = """
import json, os, urllib.request, urllib.error
from app.hklib import verify_merkle_proof

def call(route, headers, expected=200, method="GET"):
    req = urllib.request.Request("http://localhost:8080"+route, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=8) as response:
            code, data = response.status, json.load(response)
    except urllib.error.HTTPError as e:
        code, data = e.code, {}
    assert code == expected, (route.split("?")[0].split("/")[1],code,expected)
    return data

case = @CASE@
subject = @SUBJECT@
assert subject.startswith("test-erase-") and len(subject)==43
headers = {"X-HK-Role":"investigator","X-HK-Case-ID":case,"X-HK-Reason":"Controle de la preuve du lot de test"}
a = {"X-HK-Approval-A":os.environ["HK_APPROVAL_A"]}
b = {"X-HK-Approval-B":os.environ["HK_APPROVAL_B"]}
jury = {"Authorization":"Bearer "+os.environ["HK_JURY_TOKEN"]}
search = "/forensics/search?q="
path = search + @LOG@
erase = "/privacy/erase/"+subject
status = "/privacy/status/"+subject
assert not call(status,{})["erased"]
for key in headers:
    call(path,{k:v for k,v in headers.items() if k!=key},403)
call(path,headers|a,403)
call(path+"&limit=101",headers,403)
masked = call(path,headers)
assert subject not in json.dumps(masked) and masked["log"]["masked"]
proof = masked["merkle_proof"]
assert verify_merkle_proof(proof["leaf_hash"],proof["siblings"],proof["root"])
assert masked["custody"]["signature_valid"] and masked["custody"]["chain_valid"]
for query in (@BATCH@,proof["leaf_hash"],proof["root"],@IP@):
    assert call(search+query,headers)["merkle_proof"]["valid"]
clear = call(path,headers|a|b)
assert json.loads(clear["log"]["content"])["subject_id"] == subject
assert "HKDEV" not in clear["log"]["content"]
call(erase,jury|a,403,"POST")
call(erase,a|b,403,"POST")
assert not call(status,{})["erased"]
receipt = call(erase,jury|a|b,200,"POST")
assert receipt["erased"] and subject not in json.dumps(receipt)
assert call(status,{})["erased"]
after = call(path,headers|a|b)
assert after["custody"]["integrity_status"] == "erased" and after["merkle_proof"] == proof
assert subject not in json.dumps(after) and after["log"]["masked"]
call("/audit/access",{},403)
audit = call("/audit/access?case_id="+case,headers)
assert audit["chain_valid"] and len(audit["entries"])>=8
assert subject not in json.dumps(audit) and case not in json.dumps(audit)
assert any(item["result"]=="denied" for item in audit["entries"])
assert call("/audit/access?action=erase",headers)["entries"][0]["details"]==receipt["proof"]
print(json.dumps(True))
"""


def test_enquete_et_effacement(pile):
    subject = "test-erase-" + secrets.token_hex(16)
    event = f.evenement(subject_id=subject, free_text="password=HKDEV-unique-test")
    lot = f.fabriquer(logs=[event, f.evenement(1), f.evenement(2)])
    batch = lot["batch_id"]
    pile.exiger_accepte(lot)
    before = attendre(lambda: pile.maillon(batch), lambda r: len(r["storage"]) == 3)
    assert len(before["storage"]) == 3
    ip = pile.sql(f"SELECT src_ip_pseudo FROM events WHERE batch_id='{batch}' AND leaf_index=0")
    script = CHECK.replace("@CASE@", repr(secrets.token_hex(8))).replace("@SUBJECT@", repr(subject))
    script = script.replace("@LOG@", repr(event["log_id"])).replace("@BATCH@", repr(batch)).replace("@IP@", repr(ip))
    assert pile.python_api(script)
    after = pile.maillon(batch)
    for field in ("storage", "current_hash", "merkle_root", "archive_sha256", "manifest_sha256"):
        assert before[field] == after[field]
