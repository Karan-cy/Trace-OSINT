from database import engine, Base
import models # This imports the models so SQLAlchemy knows about them

def initialize_database():
    print("Creating database tables...")
    Base.metadata.create_all(bind=engine)
    print("Database tables created successfully!")

if __name__ == "__main__":
    initialize_database()