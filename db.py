import psycopg2
from psycopg2.extras import RealDictCursor

def get_db_connection():
    return psycopg2.connect(
        host="localhost",
        port="5432",
        database="dental_clinic_db",
        user="postgres",
        password="admin123",  
        cursor_factory=RealDictCursor
    )