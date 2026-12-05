from db import get_db_connection
from security import hash_password, encrypt_medical_notes

conn = get_db_connection()
cur = conn.cursor()

clinic_accounts = [
    ("sys_admin", "Admin@1234", "Admin"),
    ("dr_dentist", "Dentist@1234", "Dentist"),
    ("staff_frontdesk", "Staff@1234", "Staff"),
]

for username, raw_pw, role in clinic_accounts:
    cur.execute(
        """INSERT INTO users (username, password_hash, role)
           VALUES (%s, %s, %s) ON CONFLICT (username) DO NOTHING""",
        (username, hash_password(raw_pw), role)
    )

sample_patients = [
    ("patient_juan", "Patient@1234", "Juan Dela Cruz", "1998-05-14", "09171234567", "Cagayan de Oro City", "No known allergies. Routine cleaning."),
    ("patient_maria", "Maria@1234", "Maria Santos", "2001-11-22", "09187654321", "Lapasan, CDO", "Allergic to penicillin. Wisdom tooth checkup."),
]

for username, raw_pw, full_name, bdate, phone, addr, med_notes in sample_patients:
    cur.execute("SELECT 1 FROM users WHERE username = %s", (username,))
    if not cur.fetchone():
        cur.execute(
            """INSERT INTO patients (full_name, birthdate, phone, address, encrypted_medical_history)
               VALUES (%s, %s, %s, %s, %s) RETURNING patient_id""",
            (full_name, bdate, phone, addr, encrypt_medical_notes(med_notes))
        )
        pid = cur.fetchone()["patient_id"]
        cur.execute(
            """INSERT INTO users (username, password_hash, role, patient_id)
               VALUES (%s, %s, 'Patient', %s)""",
            (username, hash_password(raw_pw), pid)
        )

conn.commit()
cur.close()
conn.close()
print("Admin, Dentist, Staff, and Patient accounts created!")