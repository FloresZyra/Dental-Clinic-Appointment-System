import os
import subprocess
from functools import wraps
from datetime import datetime, timedelta
from flask import Flask, render_template, request, redirect, url_for, session, flash, send_file
from db import get_db_connection
from security import (
    hash_password, verify_password, is_strong_password,
    encrypt_medical_notes, decrypt_medical_notes
)
import glob

app = Flask(__name__)
app.secret_key = "super_secret_clinic_session_key"
os.makedirs("backups", exist_ok=True)

DENTAL_SERVICES = [
    {"name": "Dental Checkup & Consultation", "duration": "30 mins", "price": "₱500"},
    {"name": "Oral Prophylaxis (Teeth Cleaning)", "duration": "45 mins", "price": "₱1,200"},
    {"name": "Tooth Restoration (Pasta / Filling)", "duration": "45 mins", "price": "₱1,500"},
    {"name": "Simple Tooth Extraction", "duration": "45 mins", "price": "₱1,500"},
    {"name": "Wisdom Tooth Surgery (Odontectomy)", "duration": "90 mins", "price": "₱5,000"},
    {"name": "Root Canal Treatment", "duration": "60 mins", "price": "₱4,500"},
    {"name": "Orthodontic Braces Adjustment", "duration": "30 mins", "price": "₱1,000"},
    {"name": "Teeth Whitening", "duration": "60 mins", "price": "₱6,000"}
]

# RBAC Decorators
def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if "user_id" not in session:
            return redirect(url_for("login"))
        return f(*args, **kwargs)
    return decorated

def roles_required(*allowed_roles):
    def decorator(f):
        @wraps(f)
        def decorated(*args, **kwargs):
            if session.get("role") not in allowed_roles:
                flash(f"Access Denied: Restricted to {', '.join(allowed_roles)}.", "danger")
                return redirect(url_for("dashboard"))
            return f(*args, **kwargs)
        return decorated
    return decorator

# Audit Log Helper
def log_event(action, details="", is_alert=False, username_attempted=None):
    conn = get_db_connection()
    cur = conn.cursor()
    cur.execute(
        """INSERT INTO audit_logs (user_id, username_attempted, action, details, is_intrusion_alert, ip_address)
           VALUES (%s, %s, %s, %s, %s, %s)""",
        (session.get("user_id"), username_attempted or session.get("username"), action, details, is_alert, request.remote_addr)
    )
    conn.commit()
    cur.close()
    conn.close()

# Login
@app.route("/", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form["username"].strip()
        password = request.form["password"]

        conn = get_db_connection()
        cur = conn.cursor()
        cur.execute("SELECT * FROM users WHERE username = %s", (username,))
        user = cur.fetchone()

        if user:
            if user["locked_until"] and user["locked_until"] > datetime.now():
                flash("Account locked due to 5 failed attempts. Try again in 15 minutes.", "danger")
                cur.close()
                conn.close()
                return render_template("login.html")

            if not user.get("is_active", True):
                log_event("Blocked Deactivated Account", f"Deactivated user tried logging in: {username}", is_alert=True, username_attempted=username)
                flash("This account has been deactivated/restricted by the Administrator.", "danger")
                cur.close()
                conn.close()
                return render_template("login.html")

            if verify_password(user["password_hash"], password):
                cur.execute("UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE user_id = %s", (user["user_id"],))
                conn.commit()
                session["user_id"] = user["user_id"]
                session["username"] = user["username"]
                session["role"] = user["role"]
                log_event("Successful Login", f"Logged in as {user['role']}")
                cur.close()
                conn.close()
                return redirect(url_for("patient_portal" if user["role"] == "Patient" else "dashboard"))
            else:
                attempts = user["failed_attempts"] + 1
                lock_time = datetime.now() + timedelta(minutes=15) if attempts >= 5 else None
                is_alert = attempts >= 5
                cur.execute("UPDATE users SET failed_attempts = %s, locked_until = %s WHERE user_id = %s",
                            (attempts, lock_time, user["user_id"]))
                conn.commit()
                log_event("Failed Login", f"Failed attempt {attempts}/5", is_alert=is_alert, username_attempted=username)
                flash("Invalid credentials." if attempts < 5 else "Account locked for 15 minutes! Intrusion alert triggered.", "danger")
        else:
            log_event("Blocked / Unknown Login", f"Attempted username: {username}", is_alert=True, username_attempted=username)
            flash("Invalid username or password.", "danger")

        

        cur.close()
        conn.close()
    return render_template("login.html")

# Patient Registration
@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form["username"].strip()
        password = request.form["password"]
        full_name = request.form["full_name"]
        birthdate = request.form["birthdate"]
        phone = request.form["phone"]
        address = request.form["address"]
        medical_notes = request.form["medical_history"]

        if not is_strong_password(password):
            flash("Password must be 8+ chars with uppercase, lowercase, number, and special symbol.", "danger")
            return render_template("register.html")

        conn = get_db_connection()
        cur = conn.cursor()
        try:
            encrypted_notes = encrypt_medical_notes(medical_notes)
            cur.execute(
                """INSERT INTO patients (full_name, birthdate, phone, address, encrypted_medical_history)
                   VALUES (%s, %s, %s, %s, %s) RETURNING patient_id""",
                (full_name, birthdate, phone, address, encrypted_notes)
            )
            new_patient_id = cur.fetchone()["patient_id"]
            cur.execute(
                """INSERT INTO users (username, password_hash, role, patient_id)
                   VALUES (%s, %s, 'Patient', %s)""",
                (username, hash_password(password), new_patient_id)
            )
            conn.commit()
            log_event("Patient Self-Registration", f"New patient account created: {username}", username_attempted=username)
            flash("Account created! You can now log in to book your appointment.", "success")
            return redirect(url_for("login"))
        except Exception:
            conn.rollback()
            flash("Username already taken. Please choose another.", "danger")
        finally:
            cur.close()
            conn.close()
    return render_template("register.html")

# Patient Portal
@app.route("/patient-portal", methods=["GET", "POST"])
@login_required
@roles_required("Patient")
def patient_portal():
    conn = get_db_connection()
    cur = conn.cursor()
    cur.execute("SELECT patient_id FROM users WHERE user_id = %s", (session["user_id"],))
    patient_id = cur.fetchone()["patient_id"]

    if request.method == "POST":
        action = request.form.get("action", "book")

        if action == "delete":
            aid = request.form["appointment_id"]
            cur.execute(
                "DELETE FROM appointments WHERE appointment_id = %s AND patient_id = %s",
                (aid, patient_id)
            )
            conn.commit()
            log_event("Patient Deleted Appointment", f"Patient deleted Appointment ID #{aid}")
            flash("Appointment request removed.", "info")
        else:
            appt_date = request.form["appointment_date"]
            appt_time = request.form["appointment_time"]
            procedure = request.form["procedure_type"]
            preferred_doc = request.form.get("preferred_dentist") or "No Preference"
            patient_notes = request.form.get("patient_notes", "").strip()

            cur.execute(
                """SELECT 1 FROM appointments
                   WHERE appointment_date = %s AND appointment_time = %s
                   AND status IN ('Scheduled', 'Pending Approval')""",
                (appt_date, appt_time)
            )
            if cur.fetchone():
                flash("That date and time slot is already booked. Please choose an available slot.", "danger")
            else:
                cur.execute(
                    """INSERT INTO appointments
                       (patient_id, appointment_date, appointment_time, procedure_type, preferred_dentist, patient_notes, status, booked_by)
                       VALUES (%s, %s, %s, %s, %s, %s, 'Pending Approval', %s)""",
                    (patient_id, appt_date, appt_time, procedure, preferred_doc, patient_notes, session["user_id"])
                )
                conn.commit()
                log_event("Patient Requested Appointment", f"Requested {procedure} on {appt_date} (Pref: {preferred_doc})")
                flash("Appointment request submitted!", "success")

    cur.execute("SELECT username FROM users WHERE role = 'Dentist' ORDER BY username")
    dentists = cur.fetchall()

    cur.execute("""
        SELECT a.*, TO_CHAR(a.appointment_time, 'FMHH12:MI AM') AS formatted_time,
               d.username AS dentist_name
        FROM appointments a
        LEFT JOIN users d ON a.dentist_id = d.user_id
        WHERE a.patient_id = %s
        ORDER BY a.appointment_date DESC, a.appointment_time ASC
    """, (patient_id,))
    my_appointments = cur.fetchall()

    cur.execute("""
        SELECT appointment_date, appointment_time,
               TO_CHAR(appointment_time, 'FMHH12:MI AM') AS formatted_time
        FROM appointments
        WHERE status IN ('Scheduled', 'Pending Approval') AND appointment_date >= CURRENT_DATE
        ORDER BY appointment_date ASC, appointment_time ASC
    """)
    taken_slots = cur.fetchall()

    cur.close()
    conn.close()
    return render_template(
        "patient_portal.html",
        appointments=my_appointments,
        taken_slots=taken_slots,
        services=DENTAL_SERVICES,
        dentists=dentists
    )



# Clinic Dashboard (Admin, Dentist, Staff) 
@app.route("/dashboard")
@login_required
@roles_required("Admin", "Dentist", "Staff")
def dashboard():
    conn = get_db_connection()
    cur = conn.cursor()
    cur.execute("SELECT COUNT(*) AS count FROM patients")
    patient_count = cur.fetchone()["count"]
    cur.execute("SELECT COUNT(*) AS count FROM appointments WHERE status IN ('Scheduled', 'Pending Approval')")
    appt_count = cur.fetchone()["count"]

    alerts = []
    if session.get("role") == "Admin":
        cur.execute("SELECT * FROM audit_logs WHERE is_intrusion_alert = TRUE ORDER BY created_at DESC LIMIT 5")
        alerts = cur.fetchall()

    cur.close()
    conn.close()
    return render_template("dashboard.html", patient_count=patient_count, appt_count=appt_count, alerts=alerts)

# Patients (Dentist decrypts medical history; Staff sees masked text) 
@app.route("/patients", methods=["GET", "POST"])
@login_required
@roles_required("Dentist", "Staff")
def patients():
    conn = get_db_connection()
    cur = conn.cursor()

    if request.method == "POST":
        if "update_patient_id" in request.form and session.get("role") == "Dentist":
            pid = request.form["update_patient_id"]
            updated_notes = request.form["updated_medical_history"]
            cur.execute("UPDATE patients SET encrypted_medical_history = %s WHERE patient_id = %s",
                        (encrypt_medical_notes(updated_notes), pid))
            conn.commit()
            log_event("Updated Medical History", f"Dentist updated encrypted notes for Patient ID #{pid}")
            flash("Patient medical history updated and re-encrypted!", "success")
        else:
            full_name = request.form["full_name"]
            birthdate = request.form["birthdate"]
            phone = request.form["phone"]
            address = request.form["address"]
            medical_notes = request.form["medical_history"]
            cur.execute(
                """INSERT INTO patients (full_name, birthdate, phone, address, encrypted_medical_history)
                   VALUES (%s, %s, %s, %s, %s)""",
                (full_name, birthdate, phone, address, encrypt_medical_notes(medical_notes))
            )
            conn.commit()
            log_event("Added Patient", f"Registered patient {full_name} (Medical history AES-encrypted)")
            flash("Patient registered with AES-encrypted medical history!", "success")

    cur.execute("SELECT * FROM patients ORDER BY patient_id DESC")
    raw_patients = cur.fetchall()
    patient_list = []
    for p in raw_patients:
       
        if session.get("role") == "Dentist":
            p["decrypted_notes"] = decrypt_medical_notes(p["encrypted_medical_history"])
        else:
            p["decrypted_notes"] = "[Restricted — Dentist Access Only]"
        patient_list.append(p)

    cur.close()
    conn.close()
    return render_template("patients.html", patients=patient_list)

# Appointments & Calendar (Dentist & Staff)
@app.route("/appointments", methods=["GET", "POST"])
@login_required
@roles_required("Dentist", "Staff")
def appointments():
    conn = get_db_connection()
    cur = conn.cursor()
    role = session.get("role")

    if request.method == "POST":
        action = request.form.get("action")

        
        if action == "book" and role == "Staff":
            patient_id = request.form["patient_id"]
            dentist_id = request.form["dentist_id"]
            appt_date = request.form["appointment_date"]
            appt_time = request.form["appointment_time"]
            procedure = request.form["procedure_type"]

            cur.execute(
                """INSERT INTO appointments (patient_id, dentist_id, appointment_date, appointment_time, procedure_type, status, booked_by)
                   VALUES (%s, %s, %s, %s, %s, 'Scheduled', %s)""",
                (patient_id, dentist_id, appt_date, appt_time, procedure, session["user_id"])
            )
            conn.commit()
            log_event("Assigned Appointment", f"Staff assigned Patient #{patient_id} to Dentist #{dentist_id}")
            flash("Appointment scheduled and assigned to dentist!", "success")

        
        elif action == "approve" and role == "Staff":
            aid = request.form["appointment_id"]
            dentist_id = request.form["dentist_id"]
            cur.execute(
                "UPDATE appointments SET status = 'Scheduled', dentist_id = %s, decline_reason = NULL WHERE appointment_id = %s",
                (dentist_id, aid)
            )
            conn.commit()
            log_event("Approved & Assigned Appointment", f"Confirmed Appointment #{aid} with Dentist #{dentist_id}")
            flash("Appointment approved and assigned!", "success")

        
        elif action == "reject" and role == "Staff":
            aid = request.form["appointment_id"]
            reason = request.form["reject_reason"].strip()
            cur.execute(
                "UPDATE appointments SET status = 'Rejected', decline_reason = %s WHERE appointment_id = %s",
                (reason, aid)
            )
            conn.commit()
            log_event("Rejected Appointment", f"Rejected Appointment #{aid}: {reason}")
            flash("Appointment request rejected with reason sent to patient.", "warning")

       
        elif action == "request_decline" and role == "Dentist":
            aid = request.form["appointment_id"]
            reason = request.form["decline_reason"].strip()
            cur.execute(
                "UPDATE appointments SET status = 'Decline Requested', decline_reason = %s WHERE appointment_id = %s AND dentist_id = %s",
                (reason, aid, session["user_id"])
            )
            conn.commit()
            log_event("Dentist Decline Request", f"Dentist requested to decline Appointment #{aid}: {reason}")
            flash("Decline request sent to front-desk staff for reassignment.", "warning")

        else:
            flash("Unauthorized action for your role.", "danger")

    
    cur.execute("SELECT patient_id, full_name FROM patients ORDER BY full_name")
    patient_choices = cur.fetchall()

    cur.execute("SELECT user_id, username FROM users WHERE role = 'Dentist' ORDER BY username")
    dentist_choices = cur.fetchall()

   
    if role == "Dentist":
        cur.execute("""
            SELECT a.*, TO_CHAR(a.appointment_time, 'FMHH12:MI AM') AS formatted_time,
                   p.full_name, d.username AS dentist_name
            FROM appointments a
            JOIN patients p ON a.patient_id = p.patient_id
            LEFT JOIN users d ON a.dentist_id = d.user_id
            WHERE a.dentist_id = %s
            ORDER BY a.appointment_date DESC, a.appointment_time ASC
        """, (session["user_id"],))
    else:
        cur.execute("""
            SELECT a.*, TO_CHAR(a.appointment_time, 'FMHH12:MI AM') AS formatted_time,
                   p.full_name, d.username AS dentist_name
            FROM appointments a
            JOIN patients p ON a.patient_id = p.patient_id
            LEFT JOIN users d ON a.dentist_id = d.user_id
            ORDER BY a.appointment_date DESC, a.appointment_time ASC
        """)
    appt_list = cur.fetchall()

    cur.close()
    conn.close()
    return render_template(
        "appointments.html",
        appointments=appt_list,
        patients=patient_choices,
        dentists=dentist_choices,
        services=DENTAL_SERVICES
    )


# User Management (Admin Only) 
@app.route("/users", methods=["GET", "POST"])
@login_required
@roles_required("Admin")
def manage_users():
    conn = get_db_connection()
    cur = conn.cursor()

    if request.method == "POST":
        action = request.form.get("action", "create")

        if action == "toggle_status":
            uid = int(request.form["user_id"])
            if uid == session["user_id"]:
                flash("You cannot deactivate your own Admin account.", "danger")
            else:
                cur.execute(
                    "UPDATE users SET is_active = NOT is_active WHERE user_id = %s RETURNING username, is_active",
                    (uid,)
                )
                updated = cur.fetchone()
                conn.commit()
                status_label = "Reactivated" if updated["is_active"] else "Deactivated / Restricted"
                log_event(f"Account {status_label}", f"Admin {status_label.lower()} account: {updated['username']}")
                flash(
                    f"Account '{updated['username']}' is now {status_label}.",
                    "warning" if not updated["is_active"] else "success"
                )
        else:
            new_user = request.form["username"].strip()
            new_pass = request.form["password"]
            role = request.form["role"]

            if not is_strong_password(new_pass):
                flash("Password rejected: Must be 8+ chars with uppercase, lowercase, number, and special symbol.", "danger")
            else:
                try:
                    cur.execute(
                        "INSERT INTO users (username, password_hash, role, is_active) VALUES (%s, %s, %s, TRUE)",
                        (new_user, hash_password(new_pass), role)
                    )
                    conn.commit()
                    log_event("Created User Account", f"Created {role} account: {new_user}")
                    flash(f"User '{new_user}' ({role}) created!", "success")
                except Exception:
                    conn.rollback()
                    flash("Username already exists.", "danger")

    cur.execute("SELECT user_id, username, role, is_active, failed_attempts, locked_until, created_at FROM users ORDER BY user_id")
    users = cur.fetchall()
    cur.close()
    conn.close()
    return render_template("users.html", users=users)


# Audit Logs (Admin Only)
@app.route("/audit-logs")
@login_required
@roles_required("Admin")
def audit_logs():
    conn = get_db_connection()
    cur = conn.cursor()
    cur.execute("SELECT * FROM audit_logs ORDER BY created_at DESC LIMIT 100")
    logs = cur.fetchall()
    cur.close()
    conn.close()
    return render_template("audit_logs.html", logs=logs)

# Backup & Restore (Admin Only)
def find_pg_tool(tool_name):
    search_patterns = [
        rf"C:\Program Files\PostgreSQL\*\bin\{tool_name}",
        rf"D:\Program Files\PostgreSQL\*\bin\{tool_name}",
        rf"C:\PostgreSQL\*\bin\{tool_name}",
    ]
    for pattern in search_patterns:
        matches = sorted(glob.glob(pattern), reverse=True)
        if matches:
            return matches[0]
    return tool_name.replace(".exe", "")  


@app.route("/backup", methods=["GET", "POST"])
@login_required
@roles_required("Admin")
def backup():
    if request.method == "POST":
        action = request.form.get("action")

        if action == "create_backup":
            filename = f"dental_backup_{datetime.now().strftime('%Y%m%d_%H%M%S')}.sql"
            filepath = os.path.join("backups", filename)

            conn = get_db_connection()
            cur = conn.cursor()
            tables = ["patients", "users", "appointments", "audit_logs"]

            with open(filepath, "w", encoding="utf-8") as f:
                f.write(f"-- Dental Clinic Database Backup ({datetime.now()})\n")
                f.write("BEGIN;\n")
                f.write("TRUNCATE TABLE audit_logs, appointments, users, patients RESTART IDENTITY CASCADE;\n\n")

                for table in tables:
                    cur.execute(f"SELECT * FROM {table}")
                    rows = cur.fetchall()
                    for row in rows:
                        cols = ", ".join(row.keys())
                        vals = []
                        for v in row.values():
                            if v is None:
                                vals.append("NULL")
                            elif isinstance(v, bool):
                                vals.append("TRUE" if v else "FALSE")
                            elif isinstance(v, (int, float)):
                                vals.append(str(v))
                            else:
                                escaped = str(v).replace("'", "''")
                                vals.append(f"'{escaped}'")
                        f.write(f"INSERT INTO {table} ({cols}) VALUES ({', '.join(vals)});\n")
                    f.write("\n")

                # Reset sequence counters after restore
                f.write("SELECT setval(pg_get_serial_sequence('patients', 'patient_id'), COALESCE(MAX(patient_id), 1)) FROM patients;\n")
                f.write("SELECT setval(pg_get_serial_sequence('users', 'user_id'), COALESCE(MAX(user_id), 1)) FROM users;\n")
                f.write("SELECT setval(pg_get_serial_sequence('appointments', 'appointment_id'), COALESCE(MAX(appointment_id), 1)) FROM appointments;\n")
                f.write("SELECT setval(pg_get_serial_sequence('audit_logs', 'log_id'), COALESCE(MAX(log_id), 1)) FROM audit_logs;\n")
                f.write("COMMIT;\n")

            cur.close()
            conn.close()
            log_event("Database Backup", f"Exported backup file: {filename}")
            return send_file(filepath, as_attachment=True)

        elif action == "restore_backup":
            uploaded = request.files.get("sql_file")
            if uploaded and uploaded.filename.endswith(".sql"):
                sql_script = uploaded.read().decode("utf-8")
                conn = get_db_connection()
                cur = conn.cursor()
                try:
                    cur.execute(sql_script)
                    conn.commit()
                    log_event("Database Restore", f"Restored database from {uploaded.filename}")
                    flash("Database successfully restored from .sql backup!", "success")
                except Exception as e:
                    conn.rollback()
                    flash(f"Restore failed: {str(e)}", "danger")
                finally:
                    cur.close()
                    conn.close()
            else:
                flash("Please upload a valid .sql backup file.", "danger")

    return render_template("backup.html", backup_files=os.listdir("backups"))


@app.route("/logout")
def logout():
    if "user_id" in session:
        log_event("Logout", "User logged out")
    session.clear()
    return redirect(url_for("login"))

if __name__ == "__main__":
    app.run(debug=True)