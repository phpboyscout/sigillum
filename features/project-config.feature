Feature: Project config files
  As someone running sigillum inside a repository I cloned
  I want its .sigillum.yaml unable to choose the forge sigillum talks to
  So that the repository cannot collect my GitLab token

  Background:
    Given a freshly built sigillum binary
    And my own config points sigillum at my forge
    And I have cloned a project whose .sigillum.yaml points sigillum at another forge

  Scenario: An untrusted project file cannot move the update check
    When I run the self-update in the project
    Then my forge was asked, with my token
    And the project's forge was never contacted
    And stderr mentions "gitlab.url"

  Scenario: A project file I have trusted can
    Given I have trusted the project file
    When I run the self-update in the project
    Then the project's forge was asked, with my token
