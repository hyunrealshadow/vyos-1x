<!-- include start from interface/ipv6-address-from-pool.xml.i -->
<tagNode name="from-pool">
  <properties>
    <help>Assign an IPv6 prefix and address dynamically from a named ipv6-pool</help>
    <completionHelp>
      <path>system ipv6-pool</path>
    </completionHelp>
    <constraint>
      #include <include/constraint/alpha-numeric-hyphen-underscore-dot.xml.i>
    </constraint>
    <constraintErrorMessage>Pool name may only contain letters, numbers, dot, hyphen and underscore</constraintErrorMessage>
    <valueHelp>
      <format>txt</format>
      <description>IPv6 prefix pool name</description>
    </valueHelp>
  </properties>
  <children>
    <leafNode name="address">
      <properties>
        <help>Interface host suffix combined with the delegated subnet (e.g. ::1/64, default: ::1)</help>
        <valueHelp>
          <format>ipv6</format>
          <description>IPv6 host suffix (e.g. ::1)</description>
        </valueHelp>
        <valueHelp>
          <format>ipv6net</format>
          <description>IPv6 host suffix with prefix length (e.g. ::1/64)</description>
        </valueHelp>
        <constraint>
          <validator name="ipv6-address"/>
          <validator name="ipv6-prefix"/>
        </constraint>
      </properties>
    </leafNode>
    <leafNode name="eui64">
      <properties>
        <help>Generate the interface identifier from the interface MAC using EUI-64</help>
        <valueless/>
      </properties>
    </leafNode>
    <leafNode name="subnet-id">
      <properties>
        <help>Fixed subnet slot index within the pool prefix</help>
        <valueHelp>
          <format>u32:0-65535</format>
          <description>Zero-based subnet index inside the pool prefix</description>
        </valueHelp>
        <constraint>
          <validator name="numeric" argument="--range 0-65535"/>
        </constraint>
      </properties>
    </leafNode>
    <leafNode name="prefix-length">
      <properties>
        <help>Prefix length requested from the pool for this interface (defaults to pool prefix-length)</help>
        <valueHelp>
          <format>u32:32-128</format>
          <description>Subnet prefix length</description>
        </valueHelp>
        <constraint>
          <validator name="numeric" argument="--range 32-128"/>
        </constraint>
      </properties>
    </leafNode>
  </children>
</tagNode>
<!-- include end -->
