                                   
                                                      
                                                       
                                          
  
  
               
                           
                                                                
                                 
         
                                                        
                                                   
                                                                                                                              
  
     

package testcases.CWE643_Xpath_Injection;

import testcasesupport.*;

import javax.servlet.http.*;

public class CWE643_Xpath_Injection__Environment_67a extends AbstractTestCase
{
    static class Container
    {
        public String containerOne;
    }

    public void opa() throws Throwable
    {
        String data;

                                          
                                                                    
        data = System.getenv("ADD");

        Container dataContainer = new Container();
        dataContainer.containerOne = data;
        (new CWE643_Xpath_Injection__Environment_67b()).opaSink(dataContainer  );
    }

    public void opb() throws Throwable
    {
        opbG2B();
        opbB2G();
    }

                                                
    private void opbG2B() throws Throwable
    {
        String data;

                                         
        data = "foo";

        Container dataContainer = new Container();
        dataContainer.containerOne = data;
        (new CWE643_Xpath_Injection__Environment_67b()).opbG2BSink(dataContainer  );
    }

                                                
    private void opbB2G() throws Throwable
    {
        String data;

                                          
                                                                    
        data = System.getenv("ADD");

        Container dataContainer = new Container();
        dataContainer.containerOne = data;
        (new CWE643_Xpath_Injection__Environment_67b()).opbB2GSink(dataContainer  );
    }

                                                                          
                                                                            
                                                                             
                                                                       
       
    public static void main(String[] args) throws ClassNotFoundException,
           InstantiationException, IllegalAccessException
    {
        mainFromParent(args);
    }

}
