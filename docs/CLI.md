# Command line

The source CLI uses Python 3.11 or newer and the standard library only. The main commands are:

```text
python3 tunnelboard.py gen [--skip-host-checks]
python3 tunnelboard.py up [CLIENT ...]
python3 tunnelboard.py down [CLIENT ...]
python3 tunnelboard.py status
python3 tunnelboard.py test CLIENT
python3 tunnelboard.py shell CLIENT
python3 tunnelboard.py drivers list
python3 tunnelboard.py drivers capabilities DRIVER
python3 tunnelboard.py drivers build DRIVER
python3 tunnelboard.py auth submit CLIENT CHALLENGE_ID
python3 tunnelboard.py auth cancel CLIENT CHALLENGE_ID
python3 tunnelboard.py host-tun
python3 tunnelboard.py transport-exclusion [--resolve]
python3 tunnelboard.py routes list CLIENT
python3 tunnelboard.py routes offered CLIENT [--check]
python3 tunnelboard.py routes sync CLIENT [--add CIDR ...] [--remove CIDR ...]
python3 tunnelboard.py routes keep CLIENT CIDR | routes keep --all
python3 tunnelboard.py routes manage CLIENT CIDR
python3 tunnelboard.py install
python3 tunnelboard.py reload
python3 tunnelboard.py deactivate
python3 tunnelboard.py install-routing-service
python3 tunnelboard.py uninstall-routing-service
```

## Answering a sign-in challenge

Interactive answers are JSON read from stdin. Do not place them in the argument list:

```bash
echo '{"otp":"123456"}' | python3 tunnelboard.py auth submit customer-a <challenge-id>
```
