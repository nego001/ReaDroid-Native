#!/usr/bin/env python3
import unittest
from recovery_gradle_remediation_preflight import pom_identity

class PomIdentityTests(unittest.TestCase):
    def test_namespaced(self):
        self.assertEqual(pom_identity(b'<project xmlns="http://maven.apache.org/POM/4.0.0"><groupId>g</groupId><artifactId>a</artifactId><version>1</version></project>'),(("g","a","1"),"MAVEN_NAMESPACE"))
    def test_no_namespace(self):
        self.assertEqual(pom_identity(b'<project><groupId>g</groupId><artifactId>a</artifactId><version>1</version></project>'),(("g","a","1"),"NO_NAMESPACE"))
    def test_parent_inheritance(self):
        self.assertEqual(pom_identity(b'<project><parent><groupId>g</groupId><artifactId>p</artifactId><version>1</version></parent><artifactId>a</artifactId></project>'),(("g","a","1"),"NO_NAMESPACE"))
    def test_wrong_root(self):
        with self.assertRaises(ValueError):
            pom_identity(b'<other><groupId>g</groupId><artifactId>a</artifactId><version>1</version></other>')
    def test_unknown_namespace(self):
        with self.assertRaises(ValueError):
            pom_identity(b'<project xmlns="urn:unknown"><groupId>g</groupId><artifactId>a</artifactId><version>1</version></project>')
    def test_duplicate_field(self):
        with self.assertRaises(ValueError):
            pom_identity(b'<project><groupId>g</groupId><groupId>h</groupId><artifactId>a</artifactId><version>1</version></project>')
    def test_unresolved_property(self):
        with self.assertRaises(ValueError):
            pom_identity(b'<project><groupId>g</groupId><artifactId>a</artifactId><version>\x24{revision}</version></project>')
    def test_missing_artifact(self):
        with self.assertRaises(ValueError):
            pom_identity(b'<project><groupId>g</groupId><version>1</version></project>')
    def test_nested_identity(self):
        with self.assertRaises(ValueError):
            pom_identity(b'<project><groupId>g</groupId><artifactId><name>a</name></artifactId><version>1</version></project>')
    def test_project_fields_override_parent(self):
        self.assertEqual(pom_identity(b'<project><parent><groupId>p</groupId><artifactId>p</artifactId><version>0</version></parent><groupId>g</groupId><artifactId>a</artifactId><version>1</version></project>'),(("g","a","1"),"NO_NAMESPACE"))

if __name__=="__main__":
    unittest.main(verbosity=2)
