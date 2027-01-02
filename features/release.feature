Feature: Releasing through a TUF repository
  As the release pipeline of a project that publishes through TUF
  I want sigillum to stage what I built before anyone signs it
  So that only what the right people signed can reach my users

  # Every key is a throwaway, and the buckets are folders (sigillum spec 0010).

  Background:
    Given a freshly built sigillum binary

  Scenario: A release is staged for signing
    Given an empty working directory
    And a TUF repository that lists "widget"
    And a build for "Linux_x86_64, Darwin_arm64"
    When I stage "widget" "1.0.0"
    Then the command succeeds
    And stdout mentions "Archives  2, of which 2 uploaded now"
    And the staged release of "widget" lists "widget_1.0.0_linux_amd64.tar.gz"
    And nothing of "widget" is published
    When I stage "widget" "1.0.0"
    Then the command succeeds
    And stdout mentions "Archives  2, of which 0 uploaded now"

  Scenario: The pipeline signs what it staged
    Given an empty working directory
    And a TUF repository that lists "widget"
    And a build for "Linux_x86_64"
    When I stage "widget" "1.0.0"
    And "ci" signs the staged release of "widget"
    Then the command succeeds
    And the staged release of "widget" is signed by "ci"
    And nothing of "widget" is published

  Scenario: An approver's key can't stand in for the pipeline's
    Given an empty working directory
    And a TUF repository that lists "widget"
    And a build for "Linux_x86_64"
    When I stage "widget" "1.0.0"
    And "alice" signs the staged release of "widget"
    Then the command fails
    And stderr mentions "can't sign for the pipeline"
    And the staged release of "widget" is signed by ""

  Scenario: A release goes out once an approver has signed it
    Given an empty working directory
    And a TUF repository that lists "widget"
    And a build for "Linux_x86_64, Darwin_arm64"
    When I stage "widget" "1.0.0"
    And "ci" signs the staged release of "widget"
    And "alice" approves the staged release of "widget"
    And I publish "widget"
    Then the command succeeds
    And stdout mentions "Published widget"
    And an installed "widget" on "linux/amd64" can update to "1.0.0"
    And an installed "widget" on "darwin/arm64" can update to "1.0.0"

  Scenario: An interrupted job is run again from the start
    Given an empty working directory
    And a TUF repository that lists "widget"
    And a build for "Linux_x86_64"
    When I stage "widget" "1.0.0"
    And "ci" signs the staged release of "widget"
    And "alice" approves the staged release of "widget"
    And I publish "widget" and am cut off before clients can see it
    When I stage "widget" "1.0.0"
    And "ci" signs the staged release of "widget"
    Then the command succeeds
    When I publish "widget"
    Then the command succeeds
    And an installed "widget" on "linux/amd64" can update to "1.0.0"

  Scenario: Nothing goes out without an approver
    Given an empty working directory
    And a TUF repository that lists "widget"
    And a build for "Linux_x86_64"
    When I stage "widget" "1.0.0"
    And "ci" signs the staged release of "widget"
    And I publish "widget"
    Then the command exits with code 11
    And nothing of "widget" is published

  Scenario: A platform the next release leaves out
    Given an empty working directory
    And a TUF repository that lists "widget"
    And "widget" "1.0.0" is published for "Linux_x86_64, Darwin_arm64"
    And a build for "Linux_x86_64"
    When I stage "widget" "1.1.0"
    Then the command succeeds
    And stdout mentions "darwin/arm64"

  Scenario: A repository that a notary publishes
    Given an empty working directory
    And a TUF repository with a notary that lists "widget"
    And a build for "Linux_x86_64"
    When I stage "widget" "1.0.0"
    And "ci" signs the staged release of "widget"
    And "alice" approves the staged release of "widget"
    And I publish "widget"
    Then the command fails
    And stderr mentions "a notary publishes this repository"
    And nothing of "widget" is published
    When I refresh the repository
    Then the command fails
    And stderr mentions "a notary publishes this repository"

  Scenario: The pipeline waits for the notary to publish
    Given an empty working directory
    And a TUF repository with a notary that lists "widget"
    And a build for "Linux_x86_64"
    When I stage "widget" "1.0.0"
    And I await "widget"
    Then the command exits with code 11
    When the notary publishes the staged release of "widget"
    And I await "widget"
    Then the command succeeds
    And stdout mentions "Published widget"

  Scenario: The notary refuses a release
    Given an empty working directory
    And a TUF repository with a notary that lists "widget"
    And a build for "Linux_x86_64"
    When I stage "widget" "1.0.0"
    And the notary refuses the staged release of "widget" because "the rebuild differs"
    And I await "widget"
    Then the command exits with code 10
    And stderr mentions "the rebuild differs"

  Scenario: There is no notary to wait for
    Given an empty working directory
    And a TUF repository that lists "widget"
    And a build for "Linux_x86_64"
    When I stage "widget" "1.0.0"
    And I await "widget"
    Then the command fails
    And stderr mentions "no notary publishes that product"

  Scenario: What is published and what is waiting
    Given an empty working directory
    And a TUF repository that lists "widget"
    And "widget" "1.0.0" is published for "Linux_x86_64"
    And a build for "Linux_x86_64"
    When I stage "widget" "1.1.0"
    And "ci" signs the staged release of "widget"
    And I ask for the status of "widget"
    Then the command succeeds
    And stdout mentions "1.0.0 published, role expires in 89 days"
    And stdout mentions "1.1.0 waiting for 1 approver"

  Scenario: A daily refresh
    Given an empty working directory
    And a TUF repository that lists "widget"
    When I refresh the repository
    Then the command succeeds
    And stdout mentions "Refreshed the timestamp"

  Scenario: A mistyped repository isn't taken for a new one
    Given an empty working directory
    And a TUF repository that lists "widget"
    And a build for "Linux_x86_64"
    When I stage "widget" "1.0.0" to the repository "publishd"
    Then the command fails
    And stderr mentions "--repository"

  Scenario: A project file can't choose the buckets, even one I have trusted
    Given my own config points sigillum at my forge
    And I have cloned a project whose .sigillum.yaml points sigillum at another forge
    And a TUF repository that lists "widget"
    And a build for "Linux_x86_64"
    And the project's .sigillum.yaml says where the buckets are
    And I have trusted the project file
    When I stage "widget" "1.0.0" and say nothing about where
    Then the command fails
    And stderr mentions "nothing says where it is"
    When I move those settings to my own config
    And I stage "widget" "1.0.0" and say nothing about where
    Then the command succeeds
