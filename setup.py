from setuptools import setup, find_packages

setup(
    name='p2pool-vtc',
    version='3.0.0',
    description='P2Pool for Vertcoin (Python 3 / PyPy 3)',
    packages=find_packages(),
    package_data={'p2pool': ['bitcoin/libverthash.so']},
    python_requires='>=3.10',
    install_requires=['Twisted>=12.2.0'],
    entry_points={'console_scripts': ['p2pool-vtc=run_p2pool:main']},
)
