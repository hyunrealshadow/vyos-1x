<!-- include start from dhcp/ddns-global.xml.i -->
<node name="dynamic-dns-update">
  <properties>
    <help>Dynamically update Domain Name System (RFC4702/RFC4704)</help>
  </properties>
  <children>
    #include <include/dhcp/ddns-settings.xml.i>
    <tagNode name="tsig-key">
      <properties>
        <help>TSIG key definition for DNS updates</help>
        <constraint>
          #include <include/constraint/alpha-numeric-hyphen-underscore.xml.i>
        </constraint>
        <constraintErrorMessage>Invalid TSIG key name. May only contain letters, numbers, hyphen and underscore</constraintErrorMessage>
      </properties>
      <children>
        <leafNode name="algorithm">
          <properties>
            <help>TSIG key algorithm</help>
            <completionHelp>
              <list>md5 sha1 sha224 sha256 sha384 sha512</list>
            </completionHelp>
            <valueHelp>
              <format>md5</format>
              <description>MD5 HMAC algorithm</description>
            </valueHelp>
            <valueHelp>
              <format>sha1</format>
              <description>SHA1 HMAC algorithm</description>
            </valueHelp>
            <valueHelp>
              <format>sha224</format>
              <description>SHA224 HMAC algorithm</description>
            </valueHelp>
            <valueHelp>
              <format>sha256</format>
              <description>SHA256 HMAC algorithm</description>
            </valueHelp>
            <valueHelp>
              <format>sha384</format>
              <description>SHA384 HMAC algorithm</description>
            </valueHelp>
            <valueHelp>
              <format>sha512</format>
              <description>SHA512 HMAC algorithm</description>
            </valueHelp>
            <constraint>
              <regex>(md5|sha1|sha224|sha256|sha384|sha512)</regex>
            </constraint>
            <constraintErrorMessage>Invalid TSIG key algorithm</constraintErrorMessage>
          </properties>
        </leafNode>
        <leafNode name="secret">
          <properties>
            <help>TSIG key secret (base64-encoded)</help>
            <constraint>
              <validator name="base64"/>
            </constraint>
          </properties>
        </leafNode>
      </children>
    </tagNode>
    <tagNode name="forward-domain">
      <properties>
        <help>Forward DNS domain name</help>
        <constraint>
          <validator name="fqdn"/>
        </constraint>
        <constraintErrorMessage>Invalid forward DNS domain name</constraintErrorMessage>
      </properties>
      <children>
        <leafNode name="key-name">
          <properties>
            <help>TSIG key name for forward DNS updates</help>
            <constraint>
              #include <include/constraint/alpha-numeric-hyphen-underscore.xml.i>
            </constraint>
            <constraintErrorMessage>Invalid TSIG key name. May only contain letters, numbers, numbers, hyphen and underscore</constraintErrorMessage>
          </properties>
        </leafNode>
        #include <include/dhcp/ddns-dns-server.xml.i>
      </children>
    </tagNode>
    <tagNode name="reverse-domain">
      <properties>
        <help>Reverse DNS domain name</help>
        <constraint>
          <validator name="fqdn"/>
        </constraint>
        <constraintErrorMessage>Invalid reverse DNS domain name</constraintErrorMessage>
      </properties>
      <children>
        <leafNode name="key-name">
          <properties>
            <help>TSIG key name for reverse DNS updates</help>
            <constraint>
              #include <include/constraint/alpha-numeric-hyphen-underscore.xml.i>
            </constraint>
            <constraintErrorMessage>Invalid TSIG key name. May only contain letters, numbers, numbers, hyphen and underscore</constraintErrorMessage>
          </properties>
        </leafNode>
        #include <include/dhcp/ddns-dns-server.xml.i>
      </children>
    </tagNode>
  </children>
</node>
<!-- include end -->
