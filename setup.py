import os

from setuptools import find_packages
from setuptools import setup

version = {}
with open("./oidc_provider/version.py") as fp:
    exec(fp.read(), version)

# allow setup.py to be run from any path
os.chdir(os.path.normpath(os.path.join(os.path.abspath(__file__), os.pardir)))

setup(
    name="django-oidc-provider",
    version=version["__version__"],
    packages=find_packages(),
    include_package_data=True,
    license="MIT License",
    description="OpenID Connect Provider implementation for Django.",
    long_description="http://github.com/juanifioren/django-oidc-provider",
    url="http://github.com/juanifioren/django-oidc-provider",
    author="Juan Ignacio Fiorentino",
    author_email="juanifioren@gmail.com",
    zip_safe=False,
    python_requires=">=3.10",
    classifiers=[
        "Development Status :: 5 - Production/Stable",
        "Environment :: Web Environment",
        "Framework :: Django",
        "Framework :: Django :: 3.2",
        "Framework :: Django :: 4.2",
        "Framework :: Django :: 5.2",
        "Framework :: Django :: 6.0",
        "Framework :: Django :: 6.1",
        "Intended Audience :: Developers",
        "License :: OSI Approved :: MIT License",
        "Operating System :: OS Independent",
        "Programming Language :: Python",
        "Programming Language :: Python :: 3",
        "Programming Language :: Python :: 3.10",
        "Programming Language :: Python :: 3.11",
        "Programming Language :: Python :: 3.12",
        "Programming Language :: Python :: 3.13",
        "Programming Language :: Python :: 3.14",
        "Topic :: Internet :: WWW/HTTP",
        "Topic :: Internet :: WWW/HTTP :: Dynamic Content",
    ],
    test_suite="runtests.runtests",
    tests_require=[
        "PyJWT>=2.8.0",
        "cryptography>=3.4.0",
    ],
    install_requires=[
        "PyJWT>=2.8.0",
        "cryptography>=3.4.0",
    ],
)
