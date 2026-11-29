import os

def get_api_key():
    return os.getenv("API_KEY", "")

def add_numbers(a, b):
    return a + b