import hashlib
from app.integrity import prepare_n1_restoration, verify_object_integrity

# Objet original et copie saine
n2_data = b"HK2026 - archive originale - batch test"
expected_hash = hashlib.sha256(n2_data).hexdigest()

# N1 contient un objet corrompu
n1_data = b"HK2026 - archive CORROMPUE - batch test"

print("1. Verification initiale")
print("N1 valide :", verify_object_integrity(n1_data, expected_hash))
print("N2 valide :", verify_object_integrity(n2_data, expected_hash))

# Préparation de la restauration
result = prepare_n1_restoration(n1_data, n2_data, expected_hash)

print("\n2. Preparation de la restauration")
print("Statut :", result["status"])
print("Source :", result["source"])

# Simulation de l'écriture de la copie restaurée
restored_n1 = result["data"]

print("\n3. Verification apres restauration")
print("N1 valide :", verify_object_integrity(restored_n1, expected_hash))
print("N1 identique a N2 :", restored_n1 == n2_data)
