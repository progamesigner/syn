# Syn

Syn issues short-lived credentials for Sleipnir. It grants routine Kubernetes read access automatically and asks the designated operator through Huginn before issuing a maintenance credential.

The workstation runs a kubectl credential plugin. The server owns the access policy and calls the credential backend. Huginn receives the approval request and never handles the Kubernetes token.
