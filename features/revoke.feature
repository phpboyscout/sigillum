Feature: Issuing a revocation list
  As the holder of a tool's authority key
  I want sigillum to issue a signed revocation list
  So that installed copies of the tool stop running a bad plugin

  # A revoke can't be undone, so the command shows the change and asks. These
  # run it on a real terminal (sigillum spec 0009).

  Background:
    Given a freshly built sigillum binary
    And an empty working directory
    And an ed25519 key with a pem private half

  Scenario: The empty first list proves the key before a plugin ships
    When I issue the first revocation list and answer "demo"
    Then the command succeeds
    And a tool that reads the list at "first" is at epoch 1 and refuses nothing

  Scenario: A bad build is revoked in a hurry, on every platform
    Given I have issued the first revocation list
    And a bad plugin build "linux_amd64/demo-plugin" and "linux_arm64/demo-plugin"
    When I revoke both builds after that list and answer "demo"
    Then the command succeeds
    And the terminal showed both digests in full
    And a tool that reads the list at "second" is at epoch 2 and refuses both builds

  Scenario: Any other answer signs nothing
    When I issue the first revocation list and answer "yes"
    Then the command fails
    And stderr mentions "nothing was signed"
    And the file "first" does not exist

  Scenario: An interrupt signs nothing
    When I issue the first revocation list and interrupt it
    Then the command fails
    And the file "first" does not exist

  Scenario: A pipeline can't issue a list
    When I issue the first revocation list without a terminal
    Then the command fails
    And stderr mentions "must run in a terminal"
    And the file "first" does not exist

  # As bash's <(age -d key.age) hands a key over: never on disk in the clear.
  Scenario: The authority key is read from another program
    When I issue the first revocation list with the key from a pipe
    Then the command succeeds
    And a tool that reads the list at "first" is at epoch 1 and refuses nothing

  Scenario: A wrong passphrase signs nothing
    When I issue the first revocation list with an empty pipe for a key
    Then the command fails
    And the file "first" does not exist
