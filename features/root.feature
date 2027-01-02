Feature: Holding a root ceremony
  As the people who hold a TUF repository's offline keys
  We want sigillum to work out, show and sign the files that say who may sign releases
  So that no single key or person can change that

  # Every passphrase is typed on a real terminal (sigillum spec 0010).

  Background:
    Given a freshly built sigillum binary
    And an empty working directory
    And the offline keys "root-1, root-2, root-3, top-1, top-2"
    And public keys for "online, ci, notary, alice, alice-new"

  Scenario: A new repository's first files
    Given a plan for "widget" approved by "alice"
    When I prepare a new repository in "signing"
    Then the command succeeds
    And stdout mentions "+ widget: notary required"
    When the holders of "top-1, top-2, root-1, root-2" sign "signing"
    And I check the folder "signing"
    Then the command succeeds
    And stdout mentions "Finished."
    And a TUF client trusts the last step of "signing"

  Scenario: An approver's key is replaced at one ceremony
    Given "widget" approved by "alice" is published
    And a plan for "widget" approved by "alice-new" in place of "alice"
    When I prepare the change in "signing"
    Then the command succeeds
    And stdout mentions "Step 2 of 2"
    And stdout mentions "needs its current release signed without its retiring keys"
    When the holders of "top-1, top-2" sign "signing"
    And I check the folder "signing"
    Then the command succeeds
    And a TUF client trusts the last step of "signing"

  Scenario: A root key that comes too early is told to come back
    Given a plan for "widget" approved by "alice"
    When I prepare a new repository in "signing"
    And the holder of "root-1" signs "signing"
    Then the command fails
    And stderr mentions "once the top-level keys have signed"

  Scenario: An unfinished folder fails its check
    Given a plan for "widget" approved by "alice"
    When I prepare a new repository in "signing"
    And the holder of "top-1" signs "signing"
    And I check the folder "signing"
    Then the command fails
    And stderr mentions "still needs signatures"

  Scenario: A wrong passphrase signs nothing
    Given a plan for "widget" approved by "alice"
    When I prepare a new repository in "signing"
    And the holder of "top-1" gets the passphrase wrong for "signing"
    Then the command fails
    When I check the folder "signing"
    Then stdout mentions "0 of the 2 signatures"

  Scenario: A pipeline can't make a key
    When I make the offline key "robot" without a terminal
    Then the command fails
    And stderr mentions "has to be typed at a terminal"
    And the file "robot.pem" does not exist
