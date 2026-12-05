# Use an official, lightweight Python runtime as a parent image
FROM python:3.11-slim

# Set the working directory inside the container
WORKDIR /app

# Copy the requirements file into the container
COPY requirements.txt .

# Install dependencies, including the pure-Python SQLAlchemy
RUN pip install --no-cache-dir -r requirements.txt
RUN pip install SQLAlchemy==1.4.46 --no-binary SQLAlchemy

# Copy the rest of your application code into the container
COPY . .

# Expose port 8000 for the FastAPI server
EXPOSE 8000

# Command to run the application when the container starts
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]