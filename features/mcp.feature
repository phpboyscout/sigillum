Feature: The MCP tool surface
  As someone pointing an agent at sigillum
  I want it to serve only tools that report state or read public material
  So that an agent cannot sign, decrypt, publish, mutate config or update the binary

  # The served list is compared exactly, so a new command fails this scenario
  # until someone decides whether to expose it (sigillum spec 0003).

  Background:
    Given a freshly built sigillum binary
    And an empty working directory

  Scenario: The catalogue holds exactly the read-mostly tools
    When I browse the MCP tool catalogue
    Then the catalogue lists exactly these tools:
      | sigillum_changelog           |
      | sigillum_config_list         |
      | sigillum_config_path         |
      | sigillum_config_validate     |
      | sigillum_doctor              |
      | sigillum_doctor_report       |
      | sigillum_keys_generate       |
      | sigillum_keys_generate-image |
      | sigillum_version             |

  Scenario Outline: A withheld command cannot be called over MCP
    Given the CLI has the command behind the MCP tool "<tool>"
    When I call the MCP tool "<tool>"
    Then the MCP call is refused as unavailable

    Examples:
      | tool                     |
      | sigillum_sign            |
      | sigillum_sign_image      |
      | sigillum_keys_mint       |
      | sigillum_keys_rotate     |
      | sigillum_revoke          |
      | sigillum_root_key        |
      | sigillum_root_prepare    |
      | sigillum_root_sign       |
      | sigillum_root_check      |
      | sigillum_keys_minisign   |
      | sigillum_keys_publish    |
      | sigillum_keys_wkd        |
      | sigillum_decrypt         |
      | sigillum_certificate     |
      | sigillum_update          |
      | sigillum_config_get      |
      | sigillum_config_set      |
      | sigillum_config_trust    |

  # Otherwise an agent could swap a trust key for its own (spec 0003).
  Scenario Outline: An agent can make a key, but never overwrite one
    When I call the MCP tool "<tool>" with the flags "<flags>"
    Then the MCP call succeeds
    When I call the MCP tool "<tool>" with the flags "<flags>" and "force"
    Then the MCP call is refused for its arguments
    And no file has changed
    When I call the MCP tool "<tool>" with the flags "<flags>"
    Then the MCP call fails because "output file already exists"
    And no file has changed
    When I run "<tool>" on the CLI with the flags "<flags>" and "force"
    Then the command succeeds
    And every file has changed

    Examples:
      | tool                         | flags                                                                  |
      | sigillum_keys_generate       | algorithm=ed25519 name=Demo email=demo@example.com output=demo.asc     |
      | sigillum_keys_generate-image | output=image.pub private-output=image.key                              |

  Scenario: A withheld command still runs on the CLI
    Given an ed25519 key with a pem private half
    And a release artefact "app.tar.gz"
    When I sign that artefact as minisign for project "demo"
    Then the command succeeds

  Scenario: mcp stream refuses to serve
    When I run mcp stream
    Then the command fails
    And stderr mentions "mcp stream is withheld"
