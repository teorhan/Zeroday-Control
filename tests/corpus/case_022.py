import os


def connect_database(driver):
    return driver.connect(user="reporter", password=os.environ["REPORT_PASSWORD"])
