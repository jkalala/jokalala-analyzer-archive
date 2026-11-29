                                   
                                                             
                                                              
                                         
  
  
               
                                  
                                                                
                                 
                  
                                             
                                                                                                                                           
  
     

package testcases.CWE36_Absolute_Path_Traversal;

import testcasesupport.*;

import java.io.*;
import javax.servlet.http.*;

public class CWE36_Absolute_Path_Traversal__Environment_22b
{
    public String opaSource() throws Throwable
    {
        String data;

        if (CWE36_Absolute_Path_Traversal__Environment_22a.opaPublicStatic)
        {
                                              
                                                                        
            data = System.getenv("ADD");
        }
        else
        {
                                                                           
                                                                                           
            data = null;
        }
        return data;
    }

                                                                                                         
    public String opbG2B1Source() throws Throwable
    {
        String data;

        if (CWE36_Absolute_Path_Traversal__Environment_22a.opbG2B1PublicStatic)
        {
                                                                           
                                                                                           
            data = null;
        }
        else
        {

                                             
            data = "foo";

        }

        return data;
    }

                                                                                                        
    public String opbG2B2Source() throws Throwable
    {
        String data;

        if (CWE36_Absolute_Path_Traversal__Environment_22a.opbG2B2PublicStatic)
        {
                                             
            data = "foo";
        }
        else
        {
                                                                           
                                                                                           
            data = null;
        }

        return data;
    }
}
